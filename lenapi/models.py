"""Django-inspired model base and field helpers backed by SQLAlchemy."""

from datetime import date, datetime, time, timedelta, timezone
from typing import Any
from contextvars import ContextVar
import ipaddress
import hashlib
import math
import re
import uuid
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import BigInteger, Boolean, CheckConstraint, Column, Date, DateTime, Float, ForeignKey, Integer, Interval, JSON, MetaData, Numeric, String, Table, Text, Time, Uuid, UniqueConstraint, and_, delete, false, func, inspect, or_, select, text
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement
from sqlalchemy import cast
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, MappedColumn, Mapper, backref, declared_attr, mapped_column, object_session, relationship, selectinload
from sqlalchemy.orm.attributes import set_committed_value
from sqlalchemy.sql.elements import False_, True_
from sqlalchemy import event

from .response import HTTPException
from .project import project_object_name
from .signals import post_delete, post_save, pre_delete, pre_save


_current_session: ContextVar[Any | None] = ContextVar("lenapi_current_session", default=None)
_current_async_session: ContextVar[Any | None] = ContextVar("lenapi_current_async_session", default=None)
_current_atomic_session: ContextVar[Any | None] = ContextVar("lenapi_current_atomic_session", default=None)
_current_database_backend: ContextVar[str | None] = ContextVar(
    "lenapi_current_database_backend", default=None
)


class Aggregate:
    """Description of a SQL aggregate to be used with Model.aggregate()."""

    def __init__(self, function: str, field: str = "*"):
        if function not in {"count", "sum", "min", "max", "avg", "stddev", "variance"}:
            raise ValueError(f"Unsupported aggregate '{function}'")
        self.function = function
        self.field = field


def Count(field: str = "*") -> Aggregate:
    return Aggregate("count", field)


def Sum(field: str) -> Aggregate:
    return Aggregate("sum", field)


def Min(field: str) -> Aggregate:
    return Aggregate("min", field)


def Max(field: str) -> Aggregate:
    return Aggregate("max", field)


def Avg(field: str) -> Aggregate:
    return Aggregate("avg", field)


def StdDev(field: str) -> Aggregate:
    """Population standard deviation of non-null values."""
    return Aggregate("stddev", field)


def Variance(field: str) -> Aggregate:
    """Population variance of non-null values."""
    return Aggregate("variance", field)


class _PopulationVariance(FunctionElement):
    type = Float()
    inherit_cache = True


@compiles(_PopulationVariance)
def _compile_population_variance(element, compiler, **kwargs):
    return "var_pop(" + compiler.process(list(element.clauses)[0], **kwargs) + ")"


@compiles(_PopulationVariance, "sqlite")
def _compile_sqlite_population_variance(element, compiler, **kwargs):
    # SQLite has no built-in variance aggregate. Shift by a table-wide reference
    # before taking moments to reduce cancellation for large, close values.
    column = list(element.clauses)[0]
    reference = select(func.min(column)).correlate(None).scalar_subquery()
    value = cast(column - reference, Float)
    expression = func.avg(value * value) - func.avg(value) * func.avg(value)
    return "(" + compiler.process(expression, **kwargs) + ")"


def _convert_statistical_aggregates(row, aggregates):
    result = dict(row)
    for name, aggregate in aggregates.items():
        if aggregate.function in {"stddev", "variance"} and result[name] is not None:
            # Floating-point rounding can produce a tiny negative variance.
            variance = max(0.0, float(result[name]))
            result[name] = math.sqrt(variance) if aggregate.function == "stddev" else variance
    return result

CASCADE = "CASCADE"
SET_NULL = "SET_NULL"
PROTECT = "PROTECT"


class DatabaseBackendMismatch(RuntimeError):
    """Raised when SQL model operations are attempted with MongoDB selected."""


class ReservedModelNameError(ValueError):
    """Raised when an application declares a separate reserved framework model."""


class _CascadePolicy:
    delete = CASCADE


cascade = _CascadePolicy()
null = SET_NULL
protected = PROTECT


def set_current_session(session):
    return _current_session.set(session)


def reset_current_session(token) -> None:
    _current_session.reset(token)


def set_current_async_session(session):
    return _current_async_session.set(session)


def reset_current_async_session(token) -> None:
    _current_async_session.reset(token)


def set_current_atomic_session(session):
    return _current_atomic_session.set(session)


def reset_current_atomic_session(token) -> None:
    _current_atomic_session.reset(token)


def set_current_database_backend(backend: str | None):
    return _current_database_backend.set(backend)


def reset_current_database_backend(token) -> None:
    _current_database_backend.reset(token)


def _session():
    session = _current_session.get()
    if session is None:
        if _current_database_backend.get() == "mongodb":
            raise DatabaseBackendMismatch(
                "This app is configured with DATABASE_TYPE='mongodb', but this operation "
                "uses a SQL model (model.Model). MongoDB does not provide a SQL session. "
                "Define the record as a MongoDocument, bind that document class with "
                "YourDocument.bind(app.mongodb), and use its document API (for example, "
                "YourDocument.create()). Changing "
                "DATABASE_TYPE does not convert existing SQL tables or data; migrate that "
                "data explicitly if you are switching backends."
            )
        raise RuntimeError("Model queries require an active lenApi request with a configured database")
    return session


def _async_session(session=None):
    session = session or _current_async_session.get()
    if session is None:
        if _current_database_backend.get() == "mongodb":
            raise DatabaseBackendMismatch(
                "This app is configured with DATABASE_TYPE='mongodb', but this operation "
                "uses a SQL model (model.Model). Use a bound MongoDocument and its async "
                "document methods instead; changing DATABASE_TYPE does not convert existing "
                "SQL tables or data."
            )
        raise RuntimeError(
            "Async model queries require an active lenApi request with an AsyncDatabase, "
            "or an explicit AsyncSession argument"
        )
    return session


class _ResultList(list):
    """List of model query results with optional pagination metadata."""
    def __init__(self, model, rows, *, pagination=None):
        super().__init__(rows)
        self.model = model
        self.pagination = pagination

    @property
    def total_count(self):
        return None if self.pagination is None else self.pagination["total_count"]

    @property
    def page_count(self):
        return None if self.pagination is None else self.pagination["page_count"]

    @property
    def total_pages(self):
        """Alias for page_count, provided for clarity in API responses."""
        return self.page_count

    def special(self, foreign_key_name: str | None = None):
        """Resolve one FK/one-to-one relation for each row with a batched lookup."""
        return _load_special(self, foreign_key_name)

    def many(self, relation_name: str | None = None):
        """Eager-load a many-to-many collection for these rows."""
        return _load_collection(self, relation_name, kind="many")

    def batch(self, relation_name: str | None = None):
        """Eager-load a one-to-many collection for these rows."""
        return _load_collection(self, relation_name, kind="batch")


class _QueryResults(_ResultList):
    """Synchronous list of model rows with bulk delete support."""

    def delete(self) -> int:
        session = _session()
        if any(not isinstance(row, self.model) for row in self):
            raise ValueError("Delete model results, not projected values")
        for row in self:
            pre_delete.send(
                sender=type(row), instance=row, using=session.bind
            )
        for row in self:
            session.delete(row)
        if _current_atomic_session.get() is session:
            session.flush()
        else:
            session.commit()
        for row in self:
            post_delete.send(
                sender=type(row), instance=row, using=session.bind
            )
        return len(self)


class _AsyncQueryResults(_ResultList):
    """Async query results; deletion must go through the async queryset."""

    async def aspecial(self, foreign_key_name: str | None = None, *, session=None):
        return await _aload_special(self, foreign_key_name, session=session)

    async def amany(self, relation_name: str | None = None, *, session=None):
        return await _aload_collection(self, relation_name, kind="many", session=session)

    async def abatch(self, relation_name: str | None = None, *, session=None):
        return await _aload_collection(self, relation_name, kind="batch", session=session)


class _QuerySet:
    _FILTER_OPERATORS = {
        "exact", "iexact", "ne", "gt", "gte", "lt", "lte", "in", "notin",
        "contains", "icontains", "startswith", "istartswith", "endswith", "iendswith", "isnull",
    }

    def __init__(self, model, *, search=False, search_any=False, columns=None, ordering=None, limit=None, offset=0, **filters):
        self.model = model
        self.filters = filters
        self.search = search
        self.search_any = search_any
        self.columns = list(columns) if columns is not None else None
        self.ordering = list(ordering or [])
        self._limit = limit
        self._offset = offset
        self._validate_pagination()

    def _validate_pagination(self):
        if self._limit is not None and (isinstance(self._limit, bool) or not isinstance(self._limit, int) or self._limit < 0):
            raise HTTPException(422, "limit must be a non-negative integer")
        if isinstance(self._offset, bool) or not isinstance(self._offset, int) or self._offset < 0:
            raise HTTPException(422, "offset must be a non-negative integer")

    def special(self, relation_name: str | None = None):
        """Defer batched FK/one-to-one loading until this query is executed."""
        return _RelatedQuery(self, relation_name, "special")

    def many(self, relation_name: str | None = None):
        """Defer eager loading of a many-to-many collection until execution."""
        return _RelatedQuery(self, relation_name, "many")

    def batch(self, relation_name: str | None = None):
        """Defer eager loading of a one-to-many collection until execution."""
        return _RelatedQuery(self, relation_name, "batch")

    def _column(self, field):
        field = "id" if field == "_id" else field
        if field not in self.model.__table__.columns:
            raise ValueError(f"Unknown field '{field}' for {self.model.__name__}")
        return getattr(self.model, field)

    def _statement(self):
        selected = [self._column(field) for field in self.columns] if self.columns else [self.model]
        statement = select(*selected)
        if self.search or self.search_any:
            conditions = []
            for field, value in self.filters.items():
                column = self._column(field)
                self._require_string_field(field, column)
                conditions.append(column.ilike(f"%{value}%"))
            if conditions:
                statement = statement.where(or_(*conditions) if self.search_any else and_(*conditions))
        else:
            conditions = self._filter_conditions()
            if conditions:
                statement = statement.where(and_(*conditions))
        for field, descending in self.ordering:
            column = self._column(field)
            statement = statement.order_by(column.desc() if descending else column.asc())
        if self._limit is not None:
            statement = statement.limit(self._limit)
        if self._offset:
            statement = statement.offset(self._offset)
        return statement

    def _require_string_field(self, field, column):
        if not isinstance(column.property.columns[0].type, String):
            raise ValueError(f"Search field '{field}' on {self.model.__name__} must be a string")

    def _filter_conditions(self):
        conditions = []
        for lookup, value in self.filters.items():
            field, separator, operator = lookup.rpartition("__")
            if not separator or operator not in self._FILTER_OPERATORS:
                field, operator = lookup, "exact"
            column = self._column(field)
            if operator == "exact":
                condition = column == value
            elif operator == "iexact":
                self._require_string_field(field, column)
                condition = column.ilike(value)
            elif operator == "ne":
                condition = column != value
            elif operator == "gt":
                condition = column > value
            elif operator == "gte":
                condition = column >= value
            elif operator == "lt":
                condition = column < value
            elif operator == "lte":
                condition = column <= value
            elif operator == "in":
                if not isinstance(value, (list, tuple, set, frozenset)):
                    raise ValueError(f"Filter '{lookup}' requires a list, tuple, or set")
                condition = column.in_(value)
            elif operator == "notin":
                if not isinstance(value, (list, tuple, set, frozenset)):
                    raise ValueError(f"Filter '{lookup}' requires a list, tuple, or set")
                condition = column.not_in(value)
            elif operator == "isnull":
                if not isinstance(value, bool):
                    raise ValueError(f"Filter '{lookup}' requires a boolean")
                condition = column.is_(None) if value else column.is_not(None)
            else:
                self._require_string_field(field, column)
                if operator == "contains":
                    condition = column.contains(value)
                elif operator == "icontains":
                    condition = column.ilike(f"%{value}%")
                elif operator == "startswith":
                    condition = column.startswith(value)
                elif operator == "istartswith":
                    condition = column.ilike(f"{value}%")
                elif operator == "endswith":
                    condition = column.endswith(value)
                else:  # iendswith
                    condition = column.ilike(f"%{value}")
            conditions.append(condition)
        return conditions

    def _aggregate_statement(self, group_by, aggregates):
        if not aggregates:
            raise ValueError("Provide at least one named aggregate, such as total=Sum('amount')")
        group_fields = (group_by,) if isinstance(group_by, str) else tuple(group_by or ())
        group_columns = [self._column(field) for field in group_fields]
        selections = list(group_columns)
        for name, aggregate in aggregates.items():
            if not isinstance(aggregate, Aggregate):
                raise TypeError(f"Aggregate '{name}' must use Count(), Sum(), Min(), Max(), Avg(), StdDev(), or Variance()")
            if aggregate.function in {"stddev", "variance"}:
                column = self._column(aggregate.field)
                if not isinstance(column.property.columns[0].type, (Integer, Numeric, Float)):
                    raise ValueError(f"Statistical aggregate '{name}' requires a numeric field")
                expression = _PopulationVariance(column)
            else:
                expression = (
                    func.count() if aggregate.function == "count" and aggregate.field == "*"
                    else getattr(func, aggregate.function)(self._column(aggregate.field))
                )
            selections.append(expression.label(name))
        statement = select(*selections).select_from(self.model)
        if self.search or self.search_any:
            conditions = []
            for field, value in self.filters.items():
                column = self._column(field)
                self._require_string_field(field, column)
                conditions.append(column.ilike(f"%{value}%"))
            if conditions:
                statement = statement.where(or_(*conditions) if self.search_any else and_(*conditions))
        else:
            conditions = self._filter_conditions()
            if conditions:
                statement = statement.where(and_(*conditions))
        if group_columns:
            statement = statement.group_by(*group_columns)
        return statement

    def aggregate(self, *, group_by=None, **aggregates):
        """Return aggregate values, or one dictionary per group when grouped."""
        result = _session().execute(self._aggregate_statement(group_by, aggregates))
        if group_by is not None:
            return [_convert_statistical_aggregates(row._mapping, aggregates) for row in result]
        row = result.mappings().one()
        return _convert_statistical_aggregates(row, aggregates)

    def count(self, field: str = "*") -> int:
        """Count rows matching this query."""
        return self.aggregate(count=Count(field))["count"]

    def _pagination_metadata(self, total_count):
        limit = self._limit
        offset = self._offset
        page_count = math.ceil(total_count / limit) if limit else None
        page = (offset // limit) + 1 if limit else None
        has_next = bool(limit and offset + limit < total_count)
        has_previous = offset > 0
        return {
            "total_count": total_count,
            "page_count": page_count,
            "total_pages": page_count,
            "page": page,
            "limit": limit,
            "offset": offset,
            "has_next": has_next,
            "has_previous": has_previous,
            "next_offset": offset + limit if has_next else None,
            "previous_offset": max(0, offset - limit) if has_previous and limit else None,
        }

    def all(self, *, limit=None, offset=None):
        if limit is not None:
            self.limit(limit)
        if offset is not None:
            self.offset(offset)
        result = _session().execute(self._statement())
        pagination = None
        if self._limit is not None or self._offset:
            pagination = self._pagination_metadata(self.count())
        if not self.columns:
            return _QueryResults(self.model, result.scalars().all(), pagination=pagination)
        if len(self.columns) == 1:
            return _QueryResults(self.model, result.scalars().all(), pagination=pagination)
        return _QueryResults(
            self.model, [dict(row._mapping) for row in result], pagination=pagination
        )

    def first(self):
        result = _session().execute(self._statement())
        if not self.columns or len(self.columns) == 1:
            return result.scalars().first()
        row = result.mappings().first()
        return None if row is None else dict(row)

    def _last_query(self, total=None):
        """Build a single-row query for the end of this result set."""
        query = self._clone_with_filters({})
        ordering = list(self.ordering)
        ordered_fields = {field for field, _ in ordering}
        ordering.extend(
            (column.key, False) for column in self.model.__table__.primary_key
            if column.key not in ordered_fields
        )
        if total is None:
            query.ordering = [(field, not descending) for field, descending in ordering]
            query._offset = 0
        else:
            available = max(0, total - self._offset)
            size = available if self._limit is None else min(available, self._limit)
            if not size:
                return None
            query.ordering = ordering
            query._offset = self._offset + size - 1
        query._limit = 1
        return query

    def last(self):
        """Return the last matching row, or None. Default order is primary key."""
        total = self.count() if self._limit is not None or self._offset else None
        query = self._last_query(total)
        return None if query is None else query.first()

    def exists(self) -> bool:
        """Return whether this query matches at least one row."""
        return self.first() is not None

    def one_or_none(self):
        """Return the sole matching row, or raise if the lookup is ambiguous."""
        result = _session().execute(self._statement())
        if not self.columns:
            return result.scalars().one_or_none()
        if len(self.columns) == 1:
            return result.scalars().one_or_none()
        row = result.mappings().one_or_none()
        return None if row is None else dict(row)

    def get(self, **filters):
        """Return the sole matching model instance, or None if no row matches."""
        query = self._clone_with_filters(filters)
        return query.one_or_none()

    def _clone_with_filters(self, filters):
        return _QuerySet(
            self.model, search=self.search, search_any=self.search_any,
            columns=self.columns, ordering=self.ordering,
            limit=self._limit, offset=self._offset,
            **(self.filters | filters),
        )

    def limit(self, value: int | None):
        """Limit the number of rows returned by the next query execution."""
        self._limit = value
        self._validate_pagination()
        return self

    def offset(self, value: int):
        """Skip this many rows before returning query results."""
        self._offset = value
        self._validate_pagination()
        return self

    def values(self, *columns):
        """Select the requested columns, defaulting to all model columns."""
        selected = columns or tuple(self.model.__table__.columns.keys())
        for field in selected:
            self._column(field)
        self.columns = list(selected)
        return self

    def order(self, field):
        descending = field.startswith("-")
        name = field[1:] if descending else field
        self._column(name)
        self.ordering.append((name, descending))
        return self

    def delete(self) -> int:
        """Delete rows matching this query and return the number removed."""
        if self._limit is not None or self._offset:
            raise ValueError("Cannot delete a paginated query; remove limit and offset first")
        session = _session()
        conditions = (
            [self._column(field).ilike(f"%{value}%") for field, value in self.filters.items()]
            if self.search or self.search_any else self._filter_conditions()
        )
        row_statement = select(self.model)
        if conditions:
            row_statement = row_statement.where(
                or_(*conditions) if self.search_any else and_(*conditions)
            )
        rows = session.scalars(row_statement).all()
        for row in rows:
            pre_delete.send(sender=type(row), instance=row, using=session.bind)
        statement = delete(self.model)
        if conditions:
            statement = statement.where(or_(*conditions) if self.search_any else and_(*conditions))
        try:
            result = session.execute(statement)
            if _current_atomic_session.get() is session:
                session.flush()
            else:
                session.commit()
        except IntegrityError as exc:
            if _current_atomic_session.get() is not session:
                session.rollback()
            raise HTTPException(409, "Cannot delete records; protected records still reference them") from exc
        deleted_count = result.rowcount
        if deleted_count is None or deleted_count < 0:
            deleted_count = len(rows)
        for row in rows[:deleted_count]:
            post_delete.send(sender=type(row), instance=row, using=session.bind)
        return deleted_count

    def value(self, field: str | None = None):
        rows = self.all()
        if field is None:
            return rows
        if field not in self.model.__table__.columns:
            raise ValueError(f"Unknown field '{field}' for {self.model.__name__}")
        return [getattr(row, field) for row in rows]


class _AsyncQuerySet(_QuerySet):
    """Async SQLAlchemy query builder for the ``a*`` model operations."""

    def _clone_with_filters(self, filters):
        return _AsyncQuerySet(
            self.model, search=self.search, search_any=self.search_any,
            columns=self.columns, ordering=self.ordering,
            limit=self._limit, offset=self._offset, **(self.filters | filters),
        )

    def special(self, relation_name: str | None = None):
        return _RelatedQuery(self, relation_name, "special")

    def many(self, relation_name: str | None = None):
        return _RelatedQuery(self, relation_name, "many")

    def batch(self, relation_name: str | None = None):
        return _RelatedQuery(self, relation_name, "batch")

    def amany(self, relation_name: str | None = None):
        """Async query alias for many(); execute with await ...all()."""
        return self.many(relation_name)

    def abatch(self, relation_name: str | None = None):
        return self.batch(relation_name)

    def aspecial(self, relation_name: str | None = None):
        return self.special(relation_name)

    async def all(self, *, limit=None, offset=None, session=None):
        if limit is not None:
            self.limit(limit)
        if offset is not None:
            self.offset(offset)
        result = await _async_session(session).execute(self._statement())
        pagination = None
        if self._limit is not None or self._offset:
            pagination = self._pagination_metadata(await self.count(session=session))
        if not self.columns or len(self.columns) == 1:
            return _AsyncQueryResults(self.model, result.scalars().all(), pagination=pagination)
        return _AsyncQueryResults(
            self.model, [dict(row._mapping) for row in result], pagination=pagination
        )

    async def aggregate(self, *, group_by=None, session=None, **aggregates):
        result = await _async_session(session).execute(self._aggregate_statement(group_by, aggregates))
        if group_by is not None:
            return [_convert_statistical_aggregates(row._mapping, aggregates) for row in result]
        row = result.mappings().one()
        return _convert_statistical_aggregates(row, aggregates)

    async def count(self, field: str = "*", *, session=None) -> int:
        values = await self.aggregate(count=Count(field), session=session)
        return values["count"]

    async def first(self, *, session=None):
        result = await _async_session(session).execute(self._statement())
        if not self.columns or len(self.columns) == 1:
            return result.scalars().first()
        row = result.mappings().first()
        return None if row is None else dict(row)

    async def last(self, *, session=None):
        """Async counterpart to last(), honoring ordering and pagination."""
        active_session = session if session is not None else getattr(self, "default_session", None)
        total = await self.count(session=active_session) if self._limit is not None or self._offset else None
        query = self._last_query(total)
        return None if query is None else await query.first(session=active_session)

    async def one_or_none(self, *, session=None):
        result = await _async_session(session).execute(self._statement())
        if not self.columns or len(self.columns) == 1:
            return result.scalars().one_or_none()
        row = result.mappings().one_or_none()
        return None if row is None else dict(row)

    async def get(self, *, session=None, **filters):
        return await self._clone_with_filters(filters).one_or_none(session=session)

    async def exists(self, *, session=None) -> bool:
        return await self.one_or_none(session=session) is not None

    async def delete(self, *, session=None) -> int:
        if self._limit is not None or self._offset:
            raise ValueError("Cannot delete a paginated query; remove limit and offset first")
        active_session = _async_session(session)
        conditions = (
            [self._column(field).ilike(f"%{value}%") for field, value in self.filters.items()]
            if self.search else self._filter_conditions()
        )
        row_statement = select(self.model)
        if conditions:
            row_statement = row_statement.where(and_(*conditions))
        rows_result = await active_session.execute(row_statement)
        rows = rows_result.scalars().all()
        for row in rows:
            await pre_delete.asend(
                sender=type(row), instance=row, using=active_session.bind
            )
        statement = delete(self.model)
        if conditions:
            statement = statement.where(and_(*conditions))
        try:
            result = await active_session.execute(statement)
            if _current_atomic_session.get() is active_session:
                await active_session.flush()
            else:
                await active_session.commit()
        except IntegrityError as exc:
            if _current_atomic_session.get() is not active_session:
                await active_session.rollback()
            raise HTTPException(409, "Cannot delete records; protected records still reference them") from exc
        deleted_count = result.rowcount
        if deleted_count is None or deleted_count < 0:
            deleted_count = len(rows)
        for row in rows[:deleted_count]:
            await post_delete.asend(
                sender=type(row), instance=row, using=active_session.bind
            )
        return deleted_count


class _AsyncSingleQuery(_AsyncQuerySet):
    """Awaitable async lookup that also exposes async query operations."""

    def __init__(self, model, *, session=None, **filters):
        super().__init__(model, **filters)
        self.default_session = session

    async def _resolve(self):
        return await super().one_or_none(session=self.default_session)

    def __await__(self):
        # Preserve ``await Model.aget(**filters)`` as a concise single-row lookup.
        return self._resolve().__await__()

    async def exists(self, *, session=None) -> bool:
        active_session = self.default_session if session is None else session
        return await super().exists(session=active_session)

    async def get(self, *, session=None, **filters):
        active_session = self.default_session if session is None else session
        return await self._clone_with_filters(filters).one_or_none(session=active_session)

    async def aspecial(self, foreign_key_name: str | None = None, *, session=None):
        instance = await self._resolve() if session is None else await super().one_or_none(session=session)
        if instance is None:
            return None
        result = await _aload_special(_AsyncQueryResults(self.model, [instance]), foreign_key_name, session=session)
        return result[0]


class _ModelManager:
    def __init__(self, model):
        self.model = model

    def all(self, *, limit=None, offset=0):
        return _QuerySet(self.model, limit=limit, offset=offset).all()

    def __call__(self, *columns, **filters):
        return _SingleQuery(self.model, columns=columns or None, **filters)

    def unique(self, *columns):
        return _SingleQuery(self.model, columns=columns or None)

    def __getattr__(self, name: str):
        if name == self.model.__name__.lower():
            return lambda **filters: _SingleQuery(self.model, **filters)
        raise AttributeError(name)


class _SingleQuery(_QuerySet):
    """A unique model lookup that can check existence or return its row."""

    _query_state = {"model", "filters", "search", "search_any", "columns", "ordering", "_limit", "_offset"}

    def _instance(self):
        instance = self.one_or_none()
        if instance is None:
            raise LookupError(f"No {self.model.__name__} row matched this lookup")
        if not isinstance(instance, self.model):
            raise ValueError("This operation requires a full model lookup, not selected columns")
        return instance

    def value(self, field: str | None = None):
        if field is not None:
            self.values(field)
        return self.one_or_none()

    def get(self, **filters):
        return self._clone_with_filters(filters).one_or_none()

    def exist(self, **filters) -> bool:
        return self._clone_with_filters(filters).one_or_none() is not None

    def exists(self, **filters) -> bool:
        return self.exist(**filters)

    def save(self):
        """Save changes made through this lookup and return the model instance."""
        return self._instance().save()

    def delete(self) -> bool:
        """Delete the uniquely matching row, returning whether one was removed."""
        session = _session()
        instance = self.one_or_none()
        if instance is None:
            return False
        if not isinstance(instance, self.model):
            raise ValueError("Delete a model lookup, not a projected-column lookup")
        return instance.delete()

    def delet(self) -> bool:
        """Alias for delete(), preserving the shorter spelling."""
        return self.delete()

    def special(self, foreign_key_name: str | None = None):
        """Resolve a foreign key by column or relation name on this single-row query."""
        foreign_key_name = _relationship_name(self.model, foreign_key_name, "special")
        instance = self.one_or_none()
        if instance is None:
            return None
        foreign_key_column = self.model.__table__.columns.get(foreign_key_name)
        if foreign_key_column is None:
            foreign_key_column = next(
                (
                    column for column in self.model.__table__.columns
                    if column.foreign_keys
                    and column.info.get("lenapi_relation_name") == foreign_key_name
                ),
                None,
            )
        if foreign_key_column is None or not foreign_key_column.foreign_keys:
            raise ValueError(
                f"'{foreign_key_name}' is not a foreign key field or relation on {self.model.__name__}"
            )
        foreign_key = next(iter(foreign_key_column.foreign_keys))
        target_column = foreign_key.column
        target_model = next(
            (
                mapper.class_
                for mapper in Model.registry.mappers
                if mapper.local_table is target_column.table
            ),
            None,
        )
        if target_model is None:
            raise ValueError(
                f"No lenApi model is registered for foreign key target '{target_column.table.fullname}'"
            )
        foreign_value = getattr(instance, foreign_key_column.key)
        related = None
        if foreign_value is not None:
            related = _session().scalar(
                select(target_model).where(target_column == foreign_value)
            )
        return _SpecialResult(
            instance,
            foreign_key_column.key,
            foreign_key_column.info.get("lenapi_relation_name"),
            related,
        )

    def __getattr__(self, name):
        return getattr(self._instance(), name)

    def __setattr__(self, name, value):
        if name in self._query_state or name.startswith("_"):
            object.__setattr__(self, name, value)
            return
        setattr(self._instance(), name, value)


class _SpecialResult:
    """Proxy for a model row with one foreign-key field resolved to its model."""

    def __init__(self, instance, foreign_key_name: str, relation_name: str | None, related):
        self._instance = instance
        self._foreign_key_name = foreign_key_name
        self._relation_name = relation_name
        self._related = related

    def __getattr__(self, name):
        if name == self._foreign_key_name or name == self._relation_name:
            return self._related
        return getattr(self._instance, name)

    def __repr__(self):
        return repr(self._instance)


class _SpecialResultList(_ResultList):
    """Rows wrapped with a resolved foreign-key value; keeps page metadata."""


class _RelatedQuery:
    """Query wrapper that applies one explicit relationship loader after fetching rows."""

    def __init__(self, query, relation_name: str, kind: str):
        self.query = query
        self.relation_name = _relationship_name(query.model, relation_name, kind)
        self.kind = kind

    def all(self, **kwargs):
        if isinstance(self.query, _AsyncSingleQuery) and "session" not in kwargs:
            kwargs["session"] = self.query.default_session
        result = self.query.all(**kwargs)
        if isinstance(self.query, _AsyncQuerySet):
            async def load_async():
                rows = await result
                if self.kind == "special":
                    return await _aload_special(rows, self.relation_name, session=kwargs.get("session"))
                return await _aload_collection(
                    rows, self.relation_name, kind=self.kind, session=kwargs.get("session")
                )
            return load_async()
        if self.kind == "special":
            return _load_special(result, self.relation_name)
        return _load_collection(result, self.relation_name, kind=self.kind)

    def __await__(self):
        """Await an async relationship query; single lookups return the relation."""
        async def resolve():
            if not isinstance(self.query, _AsyncQuerySet):
                raise TypeError("Only async relationship queries can be awaited")
            if not isinstance(self.query, _AsyncSingleQuery):
                return await self.all()
            session = self.query.default_session
            instance = await self.query._resolve()
            if instance is None:
                return None
            if self.kind == "special":
                return await instance.aspecial(self.relation_name, session=session)
            if self.kind == "many":
                return await instance.amany(self.relation_name, session=session)
            return await instance.abatch(self.relation_name, session=session)
        return resolve().__await__()


def _relationship_name(model, name, kind):
    if name is not None:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Relationship name must be a non-empty string")
        return name.strip()
    if kind == "special":
        names = [column.key for column in model.__table__.columns if column.foreign_keys]
    else:
        names = [
            prop.key for prop in inspect(model).relationships
            if prop.uselist and ((prop.secondary is not None) if kind == "many" else (prop.secondary is None))
        ]
    if len(names) != 1:
        raise ValueError(
            f"{model.__name__} has {len(names)} matching {kind} relationships; "
            f"specify the relationship name explicitly"
        )
    return names[0]


def _foreign_key_column(model, name):
    name = _relationship_name(model, name, "special")
    column = model.__table__.columns.get(name)
    if column is None:
        column = next((
            candidate for candidate in model.__table__.columns
            if candidate.foreign_keys and candidate.info.get("lenapi_relation_name") == name
        ), None)
    if column is None or not column.foreign_keys:
        raise ValueError(f"'{name}' is not a foreign key field or relation on {model.__name__}")
    return column


def _load_special(rows, name):
    model = rows.model
    pagination = rows.pagination
    rows = list(rows)
    if not rows:
        return _SpecialResultList(model, [], pagination=pagination)
    column = _foreign_key_column(model, name)
    foreign_key = next(iter(column.foreign_keys))
    target_column = foreign_key.column
    target_model = next((
        mapper.class_ for mapper in Model.registry.mappers
        if mapper.local_table is target_column.table
    ), None)
    if target_model is None:
        raise ValueError("Foreign-key target is not a registered LenAPI model")
    ids = {getattr(row, column.key) for row in rows if getattr(row, column.key) is not None}
    related_by_id = {}
    if ids:
        session = object_session(rows[0]) or _session()
        related_by_id = {
            getattr(item, target_column.key): item
            for item in session.scalars(select(target_model).where(target_column.in_(ids))).all()
        }
    relation_name = column.info.get("lenapi_relation_name")
    resolved_rows = [
        _SpecialResult(
            row, column.key, relation_name,
            related_by_id.get(getattr(row, column.key)),
        )
        for row in rows
    ]
    return _SpecialResultList(model, resolved_rows, pagination=pagination)


async def _aload_special(rows, name, *, session=None):
    model = rows.model
    pagination = rows.pagination
    rows = list(rows)
    if not rows:
        return _SpecialResultList(model, [], pagination=pagination)
    column = _foreign_key_column(model, name)
    foreign_key = next(iter(column.foreign_keys))
    target_column = foreign_key.column
    target_model = next((
        mapper.class_ for mapper in Model.registry.mappers
        if mapper.local_table is target_column.table
    ), None)
    if target_model is None:
        raise ValueError("Foreign-key target is not a registered LenAPI model")
    ids = {getattr(row, column.key) for row in rows if getattr(row, column.key) is not None}
    related_by_id = {}
    if ids:
        related_result = await _async_session(session).execute(
            select(target_model).where(target_column.in_(ids))
        )
        related_by_id = {
            getattr(item, target_column.key): item for item in related_result.scalars().all()
        }
    relation_name = column.info.get("lenapi_relation_name")
    resolved_rows = [
        _SpecialResult(
            row, column.key, relation_name,
            related_by_id.get(getattr(row, column.key)),
        )
        for row in rows
    ]
    return _SpecialResultList(model, resolved_rows, pagination=pagination)


def _collection_property(model, name, kind):
    try:
        prop = inspect(model).relationships[name]
    except (KeyError, AttributeError) as exc:
        raise ValueError(f"'{name}' is not a relationship on {model.__name__}") from exc
    is_many_to_many = prop.secondary is not None
    if kind == "many" and not is_many_to_many:
        raise ValueError(f"'{name}' is not a many-to-many relationship")
    if kind == "batch" and (is_many_to_many or not prop.uselist):
        raise ValueError(f"'{name}' is not a one-to-many relationship")
    if not prop.uselist:
        raise ValueError(f"'{name}' is not a collection relationship")
    return getattr(model, name)


def _load_collection(rows, name, *, kind):
    model = rows.model
    original_rows = rows
    rows = list(rows)
    if not rows:
        return original_rows
    relationship_attr = _collection_property(model, name, kind)
    primary_keys = inspect(model).primary_key
    if len(primary_keys) != 1:
        raise ValueError("Relationship loading currently requires a single-column primary key")
    key = primary_keys[0]
    values = {getattr(row, key.key) for row in rows}
    session = object_session(rows[0]) or _session()
    session.scalars(
        select(model).where(key.in_(values)).options(selectinload(relationship_attr))
    ).all()
    return original_rows


async def _aload_collection(rows, name, *, kind, session=None):
    model = rows.model
    original_rows = rows
    rows = list(rows)
    if not rows:
        return original_rows
    relationship_attr = _collection_property(model, name, kind)
    primary_keys = inspect(model).primary_key
    if len(primary_keys) != 1:
        raise ValueError("Relationship loading currently requires a single-column primary key")
    key = primary_keys[0]
    values = {getattr(row, key.key) for row in rows}
    result = await _async_session(session).execute(
        select(model).where(key.in_(values)).options(selectinload(relationship_attr))
    )
    result.scalars().all()
    return original_rows


def _instance_collection_statement(instance, name, kind):
    model = type(instance)
    relationship_attr = _collection_property(model, name, kind)
    identity = inspect(instance).identity
    keys = inspect(model).primary_key
    if identity is None or len(keys) != 1:
        raise ValueError("Relationship loading requires a persisted model with a single-column primary key")
    return select(model).where(keys[0] == identity[0]).options(selectinload(relationship_attr))


def _instance_collection_value(instance, loaded, name):
    if loaded is None:
        raise LookupError("Model record no longer exists")
    value = getattr(loaded, name)
    if loaded is not instance:
        set_committed_value(instance, name, value)
    return value


class _TableQuery(_QuerySet):
    """Full-table query whose delete operation drops the model table."""

    def delete(self) -> bool:
        session = _session()
        connection = session.connection()
        if not inspect(connection).has_table(self.model.__tablename__):
            return False
        self.model.__table__.drop(bind=connection)
        session.commit()
        return True


class _ModelManagerDescriptor:
    def __get__(self, instance, owner):
        return _ModelManager(owner)


class _AsyncModelManager:
    """Async counterpart to the model manager for ``aget`` operations."""

    def __init__(self, model):
        self.model = model

    async def all(self, *, limit=None, offset=0, session=None):
        """Return all model rows asynchronously, with optional pagination."""
        return await _AsyncQuerySet(
            self.model, limit=limit, offset=offset
        ).all(session=session)

    def __call__(self, *, session=None, **filters):
        """Build an awaitable single-row lookup, or await its async helpers."""
        return _AsyncSingleQuery(self.model, session=session, **filters)


class _AsyncModelManagerDescriptor:
    def __get__(self, instance, owner):
        return _AsyncModelManager(owner)


class _AsyncDeleteDescriptor:
    """Support both ``await Model.adelete(**filters)`` and instance deletion."""

    def __get__(self, instance, owner):
        if instance is None:
            async def delete_matching(*, session=None, **filters):
                if not filters:
                    raise ValueError("Model.adelete requires filters; use afilter(...).delete() for bulk deletion")
                return await _AsyncQuerySet(owner, **filters).delete(session=session)
            return delete_matching

        async def delete_instance(*, session=None):
            active_session = _async_session(session)
            if not inspect(instance).persistent:
                return False
            await pre_delete.asend(
                sender=type(instance), instance=instance, using=active_session.bind
            )
            await active_session.delete(instance)
            try:
                if _current_atomic_session.get() is active_session:
                    await active_session.flush()
                else:
                    await active_session.commit()
            except IntegrityError as exc:
                if _current_atomic_session.get() is not active_session:
                    await active_session.rollback()
                raise HTTPException(
                    409,
                    f"Cannot delete {owner.__name__}; protected records still reference it",
                ) from exc
            await post_delete.asend(
                sender=type(instance), instance=instance, using=active_session.bind
            )
            return True
        return delete_instance


class Model(DeclarativeBase):
    """Base class for lenApi ORM models."""

    __abstract__ = True
    # Give SQLAlchemy constraints stable names so Alembic batch migrations
    # (notably SQLite table rebuilds) can safely add and remove them. Explicit
    # names supplied through __table_args__ or ForeignKeyField are preserved.
    metadata = MetaData(naming_convention={
        "ix": "ix_%(table_name)s_%(column_0_name)s",
        "uq": "uq_%(table_name)s_%(column_0_N_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "pk": "pk_%(table_name)s",
    })

    @classmethod
    def __table_cls__(cls, name, metadata, *args, **kwargs):
        """Namespace model tables and string foreign-key targets."""
        if cls.__module__ != __name__ and cls.__name__ in {"User", "AdminUser"}:
            if cls.__name__ == "User":
                guidance = (
                    "Rename the application model (for example, Customer), or subclass "
                    "LenAPI's User model to extend it without declaring a separate table."
                )
            else:
                guidance = (
                    "Rename the application model (for example, ProjectAdmin); "
                    "LenAPI manages its own AdminUser model."
                )
            raise ReservedModelNameError(
                f"'{cls.__name__}' is a reserved LenAPI model name. {guidance}"
            )
        for item in args:
            if isinstance(item, Column):
                for foreign_key in item.foreign_keys:
                    target = getattr(foreign_key, "_given_tokens", None)
                    table_name = getattr(target, "table_name", None)
                    if table_name:
                        foreign_key._given_tokens = target._replace(
                            table_name=project_object_name(table_name)
                        )
            elif getattr(item, "name", None):
                item.name = project_object_name(item.name)
        return Table(project_object_name(name), metadata, *args, **kwargs)

    get = _ModelManagerDescriptor()
    aget = _AsyncModelManagerDescriptor()
    adelete = _AsyncDeleteDescriptor()

    def special(self, foreign_key_name: str | None = None):
        """Return the related object for a foreign key or one-to-one field."""
        column = _foreign_key_column(type(self), foreign_key_name)
        rows = _load_special(_ResultList(type(self), [self]), foreign_key_name)
        related = getattr(rows[0], column.key)
        self._cache_special_relation(column, related)
        return related

    async def aspecial(self, foreign_key_name: str | None = None, *, session=None):
        """Async counterpart of special()."""
        column = _foreign_key_column(type(self), foreign_key_name)
        rows = await _aload_special(_AsyncQueryResults(type(self), [self]), foreign_key_name, session=session)
        related = getattr(rows[0], column.key)
        self._cache_special_relation(column, related)
        return related

    def _cache_special_relation(self, column, related):
        name = column.info.get("lenapi_relation_name")
        if not name and column.key.endswith("_id"):
            name = column.key[:-3]
        if name:
            cache = self.__dict__.setdefault("_lenapi_resolved_relations", {})
            cache[name] = (column.key, getattr(self, column.key), related)

    def many(self, relation_name: str | None = None):
        """Return this instance's many-to-many collection."""
        relation_name = _relationship_name(type(self), relation_name, "many")
        statement = _instance_collection_statement(self, relation_name, "many")
        loaded = (object_session(self) or _session()).scalars(statement).one_or_none()
        return _instance_collection_value(self, loaded, relation_name)

    async def amany(self, relation_name: str | None = None, *, session=None):
        """Async counterpart of many()."""
        relation_name = _relationship_name(type(self), relation_name, "many")
        statement = _instance_collection_statement(self, relation_name, "many")
        loaded = (await _async_session(session).execute(statement)).scalars().one_or_none()
        return _instance_collection_value(self, loaded, relation_name)

    def batch(self, relation_name: str | None = None):
        """Return this instance's one-to-many collection."""
        relation_name = _relationship_name(type(self), relation_name, "batch")
        statement = _instance_collection_statement(self, relation_name, "batch")
        loaded = (object_session(self) or _session()).scalars(statement).one_or_none()
        return _instance_collection_value(self, loaded, relation_name)

    async def abatch(self, relation_name: str | None = None, *, session=None):
        """Async counterpart of batch()."""
        relation_name = _relationship_name(type(self), relation_name, "batch")
        statement = _instance_collection_statement(self, relation_name, "batch")
        loaded = (await _async_session(session).execute(statement)).scalars().one_or_none()
        return _instance_collection_value(self, loaded, relation_name)

    def __getattr__(self, name):
        """Resolve a related model via a named relation or conventional ``<name>_id`` field.

        For example, ``tag_id = ForeignKeyField("tag.id")`` also allows
        ``instance.tag.name`` while preserving ``instance.tag_id`` as the raw
        foreign-key value.
        """
        cached = self.__dict__.get("_lenapi_resolved_relations", {}).get(name)
        if cached is not None:
            field, value, related = cached
            if getattr(self, field) == value:
                return related
        table = object.__getattribute__(self, "__table__")
        foreign_key_column = next(
            (
                column for column in table.columns
                if column.foreign_keys
                and (
                    column.info.get("lenapi_relation_name") == name
                    or column.key == f"{name}_id"
                )
            ),
            None,
        )
        if foreign_key_column is not None:
            foreign_key = next(iter(foreign_key_column.foreign_keys))
            target_column = foreign_key.column
            target_model = next((mapper.class_ for mapper in Model.registry.mappers
                                 if mapper.local_table is target_column.table), None)
            if target_model is None:
                raise AttributeError(
                    f"No model is registered for relationship '{name}'"
                )
            value = object.__getattribute__(self, foreign_key_column.key)
            if value is None:
                return None
            session = object_session(self) or _current_session.get()
            if session is None:
                raise AttributeError(
                    f"Relationship '{name}' requires an active database session"
                )
            return session.scalar(
                select(target_model).where(target_column == value)
            )
        reverse_matches = []
        for mapper in Model.registry.mappers:
            child_model = mapper.class_
            for column in child_model.__table__.columns:
                if not column.foreign_keys or column.info.get("lenapi_related_name") != name:
                    continue
                foreign_key = next(iter(column.foreign_keys))
                if foreign_key.column.table is table:
                    reverse_matches.append((child_model, column, foreign_key.column))
        if reverse_matches:
            if len(reverse_matches) != 1:
                raise AttributeError(f"Reverse relationship '{name}' is ambiguous")
            child_model, child_fk_column, target_column = reverse_matches[0]
            value = object.__getattribute__(self, target_column.key)
            session = object_session(self) or _current_session.get()
            if session is None:
                raise AttributeError(f"Relationship '{name}' requires an active database session")
            return session.scalars(
                select(child_model).where(child_fk_column == value)
            ).all()
        return object.__getattribute__(self, name)

    @declared_attr
    def id(cls):
        # If a model declares any primary key locally, use that instead of
        # silently adding ``id`` and turning the key into a composite key.
        # Single-table subclasses inherit their parent's key unchanged.
        if any(getattr(base, "__table__", None) is not None for base in cls.__bases__):
            return None
        has_local_primary_key = any(
            isinstance(value, MappedColumn)
            and getattr(getattr(value, "column", None), "primary_key", False)
            for name, value in cls.__dict__.items()
            if name != "id"
        )
        if has_local_primary_key:
            return None
        return mapped_column(Integer, primary_key=True, autoincrement=True)

    @declared_attr.directive
    def __tablename__(cls) -> str | None:
        # Subclassing a concrete model extends its table (single-table
        # inheritance). In particular, app developers can extend the
        # framework User model without defining a second `user` table.
        if any(getattr(base, "__table__", None) is not None for base in cls.__bases__):
            return None
        return cls.__name__.lower()

    @classmethod
    def create(cls, **values):
        instance = cls(**values)
        instance.save()
        return instance

    @classmethod
    async def acreate(cls, *, session=None, **values):
        """Create and persist a row using the request's AsyncSession."""
        instance = cls(**values)
        await instance.asave(session=session)
        return instance

    @classmethod
    def afilter(cls, **filters):
        """Build an async query; execute it with ``await query.all()``."""
        return _AsyncQuerySet(cls, **filters)

    @classmethod
    def aggregate(cls, *, group_by=None, **aggregates):
        """Aggregate all rows, optionally returning one result per group."""
        return _QuerySet(cls).aggregate(group_by=group_by, **aggregates)

    @classmethod
    async def aaggregate(cls, *, group_by=None, session=None, **aggregates):
        """Async counterpart of aggregate()."""
        return await _AsyncQuerySet(cls).aggregate(
            group_by=group_by, session=session, **aggregates
        )

    @classmethod
    def count(cls) -> int:
        """Count all records in this model's table."""
        return _QuerySet(cls).count()

    @classmethod
    async def acount(cls, *, session=None) -> int:
        """Async count of all records in this model's table."""
        return await _AsyncQuerySet(cls).count(session=session)

    @classmethod
    def get_or_none(cls, **filters):
        """Return the sole matching row, or None if no row matches."""
        return cls.get(**filters).get()

    @classmethod
    async def aget_or_none(cls, *, session=None, **filters):
        """Async counterpart of get_or_none()."""
        return await cls.aget(session=session, **filters)

    @classmethod
    def get_or_404(cls, **filters):
        """Return the single matching row, or raise an HTTP 404 exception."""
        instance = cls.get(**filters).get()
        if instance is None:
            raise HTTPException(404, "Not found")
        return instance

    @classmethod
    async def aget_or_404(cls, *, session=None, **filters):
        """Async counterpart to get_or_404()."""
        instance = await cls.aget(session=session, **filters)
        if instance is None:
            raise HTTPException(404, "Not found")
        return instance

    @classmethod
    def create_update(cls, defaults: dict | None = None, **lookup):
        """Create a row when lookup misses; otherwise apply defaults and save."""
        if not lookup:
            raise ValueError("create_update requires at least one lookup field")
        instance = cls.get(**lookup).get()
        if instance is None:
            return cls.create(**(lookup | (defaults or {})))
        for field, value in (defaults or {}).items():
            setattr(instance, field, value)
        return instance.save()

    @classmethod
    async def acreate_update(cls, defaults: dict | None = None, *, session=None, **lookup):
        """Async counterpart to create_update()."""
        if not lookup:
            raise ValueError("acreate_update requires at least one lookup field")
        instance = await cls.aget(session=session, **lookup)
        if instance is None:
            return await cls.acreate(session=session, **(lookup | (defaults or {})))
        for field, value in (defaults or {}).items():
            setattr(instance, field, value)
        return await instance.asave(session=session)

    @classmethod
    def update_or_404(cls, defaults: dict | None = None, **lookup):
        """Update a matching row, or raise an HTTP 404 exception."""
        if not lookup:
            raise ValueError("update_or_404 requires at least one lookup field")
        instance = cls.get_or_404(**lookup)
        for field, value in (defaults or {}).items():
            setattr(instance, field, value)
        return instance.save()

    @classmethod
    async def aupdate_or_404(cls, defaults: dict | None = None, *, session=None, **lookup):
        """Async counterpart to update_or_404()."""
        if not lookup:
            raise ValueError("aupdate_or_404 requires at least one lookup field")
        instance = await cls.aget_or_404(session=session, **lookup)
        for field, value in (defaults or {}).items():
            setattr(instance, field, value)
        return await instance.asave(session=session)


    @classmethod
    def delete_or_404(cls, **filters) -> bool:
        """Delete exactly one matching row, or raise an HTTP 404 exception."""
        if not filters:
            raise ValueError("delete_or_404 requires at least one lookup field")
        instance = cls.get_or_404(**filters)
        instance.delete()
        return True

    @classmethod
    async def adelete_or_404(cls, *, session=None, **filters) -> bool:
        """Async counterpart to delete_or_404()."""
        if not filters:
            raise ValueError("adelete_or_404 requires at least one lookup field")
        instance = await cls.aget_or_404(session=session, **filters)
        await instance.adelete(session=session)
        return True

    @classmethod
    def get_or_create(cls, defaults: dict | None = None, **lookup):
        """Return (instance, created), following Django's get_or_create convention."""
        if not lookup:
            raise ValueError("get_or_create requires at least one lookup field")
        instance = cls.get(**lookup).get()
        if instance is not None:
            return instance, False
        return cls.create(**(lookup | (defaults or {}))), True

    @classmethod
    async def aget_or_create(cls, defaults: dict | None = None, *, session=None, **lookup):
        """Async counterpart to get_or_create(); returns (instance, created)."""
        if not lookup:
            raise ValueError("aget_or_create requires at least one lookup field")
        instance = await cls.aget(session=session, **lookup)
        if instance is not None:
            return instance, False
        return await cls.acreate(session=session, **(lookup | (defaults or {}))), True

    @classmethod
    def all(cls, *, limit=None, offset=0):
        """Build a full-table query; calling delete() on it drops the table."""
        return _TableQuery(cls, limit=limit, offset=offset)

    @classmethod
    def aall(cls, *, limit=None, offset=0):
        """Build an async full-table query; execute with await query.all()."""
        return _AsyncQuerySet(cls, limit=limit, offset=offset)

    def save(self):
        """Insert or update this model instance and refresh it."""
        _validate_instance(self)
        session = _session()
        mapper = inspect(type(self))
        state = inspect(self)
        created = state.identity is None and not state.persistent
        pre_save.send(
            sender=type(self),
            instance=self,
            created=created,
            using=session.bind,
            update_fields=None,
        )
        identity = state.identity
        primary_key = mapper.primary_key[0]
        current_id = identity[0] if identity else getattr(self, primary_key.key, None)
        for column in self.__table__.columns:
            value = getattr(self, column.key)
            if not column.unique or value is None:
                continue
            if identity is not None and not state.attrs[column.key].history.has_changes():
                continue
            statement = select(self.__class__).where(getattr(self.__class__, column.key) == value)
            if current_id is not None:
                statement = statement.where(primary_key != current_id)
            if session.scalar(statement) is not None:
                raise HTTPException(
                    409,
                    _validation_error(
                        column, "unique",
                        f"Double entries are not allowed: {self.__class__.__name__}.{column.key}",
                    ),
                )
        session.add(self)
        try:
            if _current_atomic_session.get() is session:
                session.flush()
            else:
                session.commit()
            session.refresh(self)
        except IntegrityError as exc:
            if _current_atomic_session.get() is not session:
                session.rollback()
            raise HTTPException(409, "Duplicate or conflicting data") from exc
        post_save.send(
            sender=type(self),
            instance=self,
            created=created,
            using=session.bind,
            update_fields=None,
        )
        return self

    async def asave(self, *, session=None):
        """Insert or update this model instance asynchronously and refresh it."""
        _validate_instance(self)
        active_session = _async_session(session)
        mapper = inspect(type(self))
        state = inspect(self)
        created = state.identity is None and not state.persistent
        await pre_save.asend(
            sender=type(self),
            instance=self,
            created=created,
            using=active_session.bind,
            update_fields=None,
        )
        identity = state.identity
        primary_key = mapper.primary_key[0]
        current_id = identity[0] if identity else getattr(self, primary_key.key, None)
        for column in self.__table__.columns:
            value = getattr(self, column.key)
            if not column.unique or value is None:
                continue
            if identity is not None and not state.attrs[column.key].history.has_changes():
                continue
            statement = select(self.__class__).where(getattr(self.__class__, column.key) == value)
            if current_id is not None:
                statement = statement.where(primary_key != current_id)
            if (await active_session.scalar(statement)) is not None:
                raise HTTPException(
                    409,
                    _validation_error(
                        column, "unique",
                        f"Double entries are not allowed: {self.__class__.__name__}.{column.key}",
                    ),
                )
        active_session.add(self)
        try:
            if _current_atomic_session.get() is active_session:
                await active_session.flush()
            else:
                await active_session.commit()
            await active_session.refresh(self)
        except IntegrityError as exc:
            if _current_atomic_session.get() is not active_session:
                await active_session.rollback()
            raise HTTPException(409, "Duplicate or conflicting data") from exc
        await post_save.asend(
            sender=type(self),
            instance=self,
            created=created,
            using=active_session.bind,
            update_fields=None,
        )
        return self

    def delete(self) -> bool:
        """Delete this model instance, commit, and report whether it was persisted."""
        from sqlalchemy import inspect as sqlalchemy_inspect

        session = _session()
        if not sqlalchemy_inspect(self).persistent:
            return False
        pre_delete.send(sender=type(self), instance=self, using=session.bind)
        session.delete(self)
        try:
            if _current_atomic_session.get() is session:
                session.flush()
            else:
                session.commit()
        except IntegrityError as exc:
            if _current_atomic_session.get() is not session:
                session.rollback()
            raise HTTPException(
                409,
                f"Cannot delete {self.__class__.__name__}; protected records still reference it",
            ) from exc
        post_delete.send(sender=type(self), instance=self, using=session.bind)
        return True

    def delet(self) -> bool:
        """Alias for delete()."""
        return self.delete()

    @classmethod
    def filter(cls, **filters):
        return _QuerySet(cls, **filters)

    @classmethod
    def search(cls, **terms):
        """Find rows by case-insensitive substring matches on string fields."""
        return _QuerySet(cls, search=True, **terms)

    @classmethod
    def search_any(cls, query: str, *fields):
        """Search a term across selected string fields using OR matching."""
        if not isinstance(query, str) or not query:
            raise ValueError("search query must be a non-empty string")
        if not fields:
            fields = tuple(
                column.key for column in cls.__table__.columns
                if isinstance(column.type, String)
            )
        if not fields:
            raise ValueError(f"{cls.__name__} has no string fields to search")
        return _QuerySet(cls, search_any=True, **{field: query for field in fields})

    @classmethod
    def asearch(cls, **terms):
        """Build an async case-insensitive substring search across all terms."""
        return _AsyncQuerySet(cls, search=True, **terms)

    @classmethod
    def asearch_any(cls, query: str, *fields):
        """Build an async OR search across selected string fields."""
        if not isinstance(query, str) or not query:
            raise ValueError("search query must be a non-empty string")
        if not fields:
            fields = tuple(
                column.key for column in cls.__table__.columns
                if isinstance(column.type, String)
            )
        if not fields:
            raise ValueError(f"{cls.__name__} has no string fields to search")
        return _AsyncQuerySet(cls, search_any=True, **{field: query for field in fields})

    @classmethod
    def unique(cls, **filters):
        """Build a lookup that requires at most one matching row."""
        return _SingleQuery(cls, **filters)


@event.listens_for(Column, "after_parent_attach")
def _install_non_negative_constraint(column, table):
    """Add a DB CHECK constraint as soon as a Positive* column joins a table."""
    if (
        not column.info.get("lenapi_non_negative")
        or column.info.get("lenapi_non_negative_constraint_added")
    ):
        return
    name = _bounded_constraint_name(
        f"ck_{table.name}_{column.name}_non_negative"
    )
    if not any(constraint.name == name for constraint in table.constraints):
        table.append_constraint(CheckConstraint(
            column >= 0,
            name=name,
            info={"lenapi_generated_non_negative": True},
        ))
        # Alembic reconstructs tables by attaching copied Columns before it
        # reattaches the table's existing constraints. Preserve this marker in
        # Column.info so reconstruction does not append a second copy.
        column.info["lenapi_non_negative_constraint_added"] = True


def _bounded_constraint_name(name: str, max_length: int = 63) -> str:
    """Keep generated constraint identifiers within portable DB limits.

    PostgreSQL allows 63-byte identifiers. Preserve the readable prefix and
    append a deterministic digest so long table/column names remain unique
    and stable between model imports and Alembic runs.
    """
    if len(name.encode("utf-8")) <= max_length:
        return name
    digest = hashlib.sha1(name.encode("utf-8")).hexdigest()[:8]
    prefix_budget = max_length - len(digest) - 1
    prefix = name.encode("utf-8")[:prefix_budget].decode("utf-8", errors="ignore")
    return f"{prefix}_{digest}"


@event.listens_for(Mapper, "after_mapper_constructed")
def _prefer_explicit_non_negative_constraint(mapper, model_class):
    """Avoid emitting an automatic CHECK beside an equivalent explicit one.

    SQLAlchemy attaches mapped columns before applying ``__table_args__``.
    Therefore the column-attachment listener above cannot see a matching
    explicit constraint declared in ``__table_args__``. Once mapping is
    complete, discard only LenAPI's generated copy when that name already
    belongs to another constraint.
    """
    table = mapper.local_table
    if table is None:
        return

    checks = [
        constraint for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
    ]
    generated = [
        constraint for constraint in checks
        if constraint.info.get("lenapi_generated_non_negative")
    ]
    for constraint in generated:
        if any(
            other is not constraint and other.name == constraint.name
            for other in checks
        ):
            table.constraints.discard(constraint)


def _normalize_nullability(kwargs):
    """Accept Django's ``null`` spelling as an alias for ``nullable``."""
    if "null" not in kwargs:
        return kwargs
    null_value = kwargs.pop("null")
    if not isinstance(null_value, bool):
        raise TypeError("null must be a boolean")
    if "nullable" in kwargs:
        nullable_value = kwargs["nullable"]
        if not isinstance(nullable_value, bool):
            raise TypeError("nullable must be a boolean")
        if nullable_value != null_value:
            raise ValueError("Pass matching values for null and nullable, or use only one")
    kwargs["nullable"] = null_value
    return kwargs


def _field(sql_type: Any, **kwargs):
    _normalize_nullability(kwargs)
    if "related_name" in kwargs:
        raise TypeError(
            "related_name is only supported by ForeignKeyField, OneToOneField, and ManyToManyField"
        )
    blank = kwargs.pop("blank", True)
    info = dict(kwargs.pop("info", {}) or {})
    error_messages = kwargs.pop("error_messages", None)
    if error_messages is not None:
        if not isinstance(error_messages, dict) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in error_messages.items()
        ):
            raise TypeError("error_messages must be a mapping of rule names to message strings")
        info["error_messages"] = dict(error_messages)
    info.setdefault("blank", blank)
    kwargs["info"] = info
    kwargs.setdefault("nullable", True)
    return mapped_column(sql_type, **kwargs)


def AutoField(**kwargs):
    """Declare an integer primary key; `Model` already provides `id` by default."""
    kwargs.setdefault("primary_key", True)
    kwargs.setdefault("autoincrement", True)
    kwargs.setdefault("nullable", False)
    return _field(Integer, **kwargs)


def IntegerField(**kwargs):
    return _field(Integer, **kwargs)


def PositiveIntegerField(**kwargs):
    """Declare a non-negative integer with a database CHECK constraint."""
    return _positive_field(Integer, **kwargs)


def BigIntegerField(**kwargs):
    """Declare a signed 64-bit integer column."""
    return _field(BigInteger, **kwargs)


BigIntField = BigIntegerField


def PositiveBigIntegerField(**kwargs):
    """Declare a non-negative 64-bit integer with a database CHECK constraint."""
    return _positive_field(BigInteger, **kwargs)


def _positive_field(sql_type, **kwargs):
    info = dict(kwargs.pop("info", {}) or {})
    info["lenapi_non_negative"] = True
    info["lenapi_validation"] = "non_negative"
    return _field(sql_type, info=info, **kwargs)


def StringField(max_length: int = 255, **kwargs):
    return _field(String(max_length), **kwargs)


def UUIDField(**kwargs):
    """Declare a native UUID column, generating a UUID4 when omitted."""
    kwargs.setdefault("default", uuid.uuid4)
    info = dict(kwargs.pop("info", {}) or {})
    info["lenapi_validation"] = "uuid"
    return _field(Uuid(as_uuid=True), info=info, **kwargs)


def _upload_field(upload_to: str, max_length: int, media_type: str, **kwargs):
    upload_to = upload_to.strip("/")
    if not upload_to or any(part in {".", ".."} for part in upload_to.split("/")):
        raise ValueError("upload_to must be a safe relative directory")
    max_size = kwargs.pop("max_size", None)
    if max_size is not None and (isinstance(max_size, bool) or not isinstance(max_size, int) or max_size <= 0):
        raise ValueError("max_size must be a positive integer")
    info = dict(kwargs.pop("info", {}) or {})
    info.update({"upload_to": upload_to, "media_type": media_type})
    if max_size is not None:
        info["max_size"] = max_size
    return _field(String(max_length), info=info, **kwargs)


def ImageField(upload_to: str = "uploads/images", max_length: int = 500, **kwargs):
    """Store a relative image path; upload bytes through ``Request.form()``."""
    return _upload_field(upload_to, max_length, "image", **kwargs)


def FileField(upload_to: str = "uploads/files", max_length: int = 500, **kwargs):
    """Store a path for non-image uploads; use UploadFile.save(type='file')."""
    return _upload_field(upload_to, max_length, "file", **kwargs)


def FileImageField(upload_to: str = "uploads", max_length: int = 500, **kwargs):
    """Store a path for either image or non-image uploads."""
    return _upload_field(upload_to, max_length, "file_image", **kwargs)


def EmailField(max_length: int = 254, **kwargs):
    """Declare a string column intended for an email address."""
    info = dict(kwargs.pop("info", {}) or {})
    info["lenapi_validation"] = "email"
    return _field(String(max_length), info=info, **kwargs)


def IPField(max_length: int = 45, **kwargs):
    """Declare a string column sized for IPv4 or IPv6 addresses."""
    info = dict(kwargs.pop("info", {}) or {})
    info["lenapi_validation"] = "ip"
    return _field(String(max_length), info=info, **kwargs)


def PhoneField(max_length: int = 18, *, countries: list[str] | None = None, **kwargs):
    """Declare a string phone column accepting international or local numbers.

    International values begin with ``+`` and a country code. Local values may
    begin with ``0`` (for example, ``"08099448550"``). Store phone numbers as
    strings so leading zeroes are preserved.
    """
    info = dict(kwargs.pop("info", {}) or {})
    info["lenapi_validation"] = "phone"
    if countries is not None:
        if not isinstance(countries, (list, tuple, set)) or not countries or any(
            not isinstance(code, str) or re.fullmatch(r"\+[1-9][0-9]{0,2}", code) is None
            for code in countries
        ):
            raise ValueError("countries must contain international calling codes such as '+234'")
        info["lenapi_phone_countries"] = sorted(set(countries))
    return _field(String(max_length), info=info, **kwargs)


def URLField(max_length: int = 2048, *, secured: bool = False, **kwargs):
    """Accept HTTP(S) or www URLs; secured=True requires an explicit HTTPS scheme."""
    if not isinstance(secured, bool):
        raise TypeError("secured must be a boolean")
    info = dict(kwargs.pop("info", {}) or {})
    info["lenapi_validation"] = "url"
    info["lenapi_url_secured"] = secured
    return _field(String(max_length), info=info, **kwargs)


def TextField(**kwargs):
    return _field(Text, **kwargs)


# Spelling aliases for projects that prefer the original snake-style names.
Email_field = EmailField
IP_field = IPField
Phone_field = PhoneField
TExtfield = TextField


def BooleanField(**kwargs):
    """Declare a boolean column that defaults to ``True`` unless overridden.

    Normalize SQLAlchemy's dialect-compiled Boolean server defaults to stable
    SQL literals. Alembic otherwise renders ``false()`` as ``0`` when a
    revision is generated against SQLite, which PostgreSQL rejects later.
    """
    kwargs.setdefault("default", True)
    server_default = kwargs.get("server_default")
    expression = getattr(server_default, "arg", server_default)
    if isinstance(expression, False_):
        kwargs["server_default"] = text("false")
    elif isinstance(expression, True_):
        kwargs["server_default"] = text("true")
    return _field(Boolean, **kwargs)


def FloatField(**kwargs):
    return _field(Float, **kwargs)


def DecimalField(max_digits: int = 10, decimal_places: int = 2, **kwargs):
    """Declare a fixed-precision decimal column returning ``decimal.Decimal`` values."""
    if max_digits <= 0 or decimal_places < 0 or decimal_places > max_digits:
        raise ValueError("DecimalField requires max_digits > 0 and 0 <= decimal_places <= max_digits")
    return _field(Numeric(precision=max_digits, scale=decimal_places, asdecimal=True), **kwargs)


def _auto_add_now(kwargs, default_factory):
    auto_add_now = kwargs.pop("auto_add_now", None)
    if auto_add_now is None:
        auto_add_now = "default" not in kwargs and "server_default" not in kwargs
    if not isinstance(auto_add_now, bool):
        raise TypeError("auto_add_now must be a boolean")
    if auto_add_now:
        if "default" in kwargs or "server_default" in kwargs:
            raise ValueError("auto_add_now cannot be combined with default or server_default")
        kwargs["default"] = default_factory


def DateTimeField(**kwargs):
    _auto_add_now(kwargs, lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    return _field(DateTime, **kwargs)


def DateField(**kwargs):
    """Declare a date, optionally using a named timezone for automatic dates."""
    zone_name = kwargs.pop("timezone", "UTC")
    if not isinstance(zone_name, str):
        raise TypeError("timezone must be an IANA timezone name")
    try:
        zone = ZoneInfo(zone_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"Unknown timezone: {zone_name}") from exc

    add_now = kwargs.pop("auto_now_add", None)
    update_now = kwargs.pop("auto_now", False)
    for name, value in (("auto_now_add", add_now), ("auto_now", update_now)):
        if value is not None and not isinstance(value, bool):
            raise TypeError(f"{name} must be a boolean")
    if add_now is not None and "auto_add_now" in kwargs:
        raise ValueError("Use either auto_now_add or auto_add_now")
    if update_now and (add_now or kwargs.get("auto_add_now")):
        raise ValueError("auto_now cannot be combined with auto_now_add or auto_add_now")
    today = lambda: datetime.now(zone).date()
    if update_now:
        if any(key in kwargs for key in ("default", "server_default", "onupdate")):
            raise ValueError("auto_now cannot be combined with default, server_default or onupdate")
        kwargs["default"] = today
        kwargs["onupdate"] = today
    else:
        if add_now is not None:
            kwargs["auto_add_now"] = add_now
        _auto_add_now(kwargs, today)
    return _field(Date, **kwargs)


def TimeField(**kwargs):
    _auto_add_now(kwargs, lambda: datetime.now(timezone.utc).time().replace(tzinfo=None))
    return _field(Time, **kwargs)


def DurationField(*, weeks=0, days=0, hours=0, minutes=0, seconds=0,
                  milliseconds=0, microseconds=0, **kwargs):
    """Store a fixed time interval as a ``datetime.timedelta``.

    Pass one or more ``timedelta`` units as the default, e.g.
    ``DurationField(weeks=1)``. Calendar months and years are not fixed
    durations; calculate those expiry dates with calendar-aware logic.
    """
    units = {"weeks": weeks, "days": days, "hours": hours, "minutes": minutes,
             "seconds": seconds, "milliseconds": milliseconds, "microseconds": microseconds}
    if any(value != 0 for value in units.values()):
        if "default" in kwargs or "server_default" in kwargs:
            raise ValueError("DurationField unit arguments cannot be combined with default or server_default")
        kwargs["default"] = timedelta(**units)
    elif "default" in kwargs and not isinstance(kwargs["default"], (timedelta, type(None))):
        raise TypeError("DurationField default must be a datetime.timedelta")
    return _field(Interval(), **kwargs)


def _validation_error(column, rule: str, default_message: str):
    messages = column.info.get("error_messages", {})
    return messages.get(rule, default_message)


def _valid_email_address(value) -> bool:
    """Require a dot-atom local part and a domain with a public-style suffix."""
    if not isinstance(value, str) or len(value) > 254 or value.count("@") != 1:
        return False
    local, domain = value.rsplit("@", 1)
    if not local or len(local.encode("utf-8")) > 64:
        return False
    if not re.fullmatch(r"[\w!#$%&'*+/=?^\x60{|}~-]+(?:\.[\w!#$%&'*+/=?^\x60{|}~-]+)*", local):
        return False
    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2:
        return False
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        return False
    return re.fullmatch(r"(?:[a-z]{2,63}|xn--[a-z0-9-]+)", labels[-1]) is not None


def _valid_url(value) -> bool:
    """Accept HTTP(S) or www URLs with a valid host, or explicit local/IP hosts."""
    if not isinstance(value, str) or not value or any(
        char.isspace() or ord(char) < 32 or char == "\\" for char in value
    ):
        return False
    lowered = value.lower()
    if lowered.startswith("www."):
        candidate = f"https://{value}"
    elif lowered.startswith(("http://", "https://")):
        candidate = value
    else:
        return False
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
        parsed.port  # Validate port syntax and range.
        if not host:
            return False
        if host.lower() == "localhost":
            return True
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            if host.lower().startswith("www."):
                host = host[4:]
            return _valid_email_address(f"x@{host}")
    except ValueError:
        return False


def _validate_instance(instance):
    for column in instance.__table__.columns:
        rule = column.info.get("lenapi_validation")
        value = getattr(instance, column.key)
        if value is None or rule is None:
            continue
        message = None
        if rule == "email":
            valid = _valid_email_address(value)
            message = _validation_error(column, rule, "Enter a valid email address")
        elif rule == "phone":
            valid = isinstance(value, str) and re.fullmatch(
                r"(?:\+[1-9][0-9]{0,16}|0[0-9]{7,17})", value
            ) is not None
            countries = column.info.get("lenapi_phone_countries")
            if countries:
                valid = (
                    valid and re.fullmatch(r"\+[1-9][0-9]{6,14}", value) is not None
                    and any(value.startswith(code) and len(value) > len(code) for code in countries)
                )
            message = _validation_error(
                column,
                rule,
                "Enter a phone number with an allowed country code" if countries else
                "Enter a phone number with +country code or a local number starting with 0 (up to 18 digits)",
            )
        elif rule == "ip":
            try:
                ipaddress.ip_address(value)
                valid = isinstance(value, str)
            except (ValueError, TypeError):
                valid = False
            message = _validation_error(column, rule, "Enter a valid IPv4 or IPv6 address")
        elif rule == "url":
            valid = _valid_url(value)
            secured = column.info.get("lenapi_url_secured")
            if secured:
                valid = valid and value.lower().startswith("https://")
            message = _validation_error(
                column, rule, "Enter a valid HTTPS URL" if secured else "Enter a valid http, https, or www URL"
            )
        elif rule == "uuid":
            try:
                normalized = value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
                setattr(instance, column.key, normalized)
                valid = True
            except (ValueError, TypeError, AttributeError):
                valid = False
            message = _validation_error(column, rule, "Enter a valid UUID")
        elif rule == "non_negative":
            valid = isinstance(value, int) and not isinstance(value, bool) and value >= 0
            message = _validation_error(column, "min_value", "Value must be zero or greater")
        else:
            continue
        if not valid:
            raise HTTPException(422, message)


def JSONField(**kwargs):
    return _field(JSON, **kwargs)


def ForeignKeyField(
    target: str | type,
    *,
    model=PROTECT,
    on_delete: str | None = None,
    relation_name: str | None = None,
    related_name: str | None = None,
    **kwargs,
):
    """Declare a FK using a model class or ``"table.column"`` target.

    ``relation_name`` names the related-model attribute, for example
    ``namespace_id = ForeignKeyField(AdminNamespace, relation_name="namespace")``.
    """
    _normalize_nullability(kwargs)
    if isinstance(target, type) and hasattr(target, "__table__"):
        primary_key = next(iter(target.__table__.primary_key.columns), None)
        if primary_key is None:
            raise ValueError(f"Foreign-key target {target.__name__} has no primary key")
        target = f"{target.__table__.fullname}.{primary_key.name}"
    elif not isinstance(target, str):
        raise TypeError("ForeignKeyField target must be a model class or 'table.column' string")
    if not target.strip():
        raise ValueError("ForeignKeyField target cannot be empty")
    if relation_name is not None:
        if not isinstance(relation_name, str) or not relation_name.strip():
            raise ValueError("relation_name must be a non-empty string")
        info = dict(kwargs.pop("info", {}) or {})
        info["lenapi_relation_name"] = relation_name.strip()
        kwargs["info"] = info
    if related_name is not None:
        if not isinstance(related_name, str) or not related_name.strip():
            raise ValueError("related_name must be a non-empty string")
        info = dict(kwargs.pop("info", {}) or {})
        info["lenapi_related_name"] = related_name.strip()
        kwargs["info"] = info
    constraint_name = kwargs.pop("constraint_name", None)
    policies = {CASCADE: "CASCADE", SET_NULL: "SET NULL", PROTECT: "RESTRICT"}
    # Keep on_delete as a readable alias while accepting the requested `model=` API.
    if on_delete is not None:
        if model != PROTECT:
            raise ValueError("Pass either model= or on_delete=, not both")
        model = on_delete
    on_delete = model
    if isinstance(on_delete, str):
        normalized = on_delete.upper().replace(".", "_")
        aliases = {
            "CASCADE_DELETE": CASCADE,
            "NULL": SET_NULL,
            "PROTECTED": PROTECT,
        }
        on_delete = aliases.get(normalized, normalized)
    if on_delete not in policies:
        raise ValueError("on_delete must be CASCADE, SET_NULL, or PROTECT")
    nullable = kwargs.pop("nullable", True)
    if on_delete == SET_NULL and not nullable:
        raise ValueError("ForeignKeyField(on_delete=SET_NULL) requires nullable=True")
    return _field(
        ForeignKey(target, name=constraint_name, ondelete=policies[on_delete]),
        nullable=nullable,
        **kwargs,
    )


def OneToOneField(target: str | type, *, model=PROTECT, on_delete: str | None = None, **kwargs):
    """Declare a unique foreign key, giving the relationship one-to-one semantics."""
    if kwargs.get("unique") is False:
        raise ValueError("OneToOneField always enforces uniqueness")
    kwargs["unique"] = True
    return ForeignKeyField(target, model=model, on_delete=on_delete, **kwargs)


def OneToManyField(target: str | type, *, foreign_key: str, back_populates: str | None = None):
    """Declare the parent-side collection for a child's ForeignKeyField.

    Example::

        class Course(Model):
            students = OneToManyField("Student", foreign_key="course_id")

        class Student(Model):
            course_id = ForeignKeyField(Course)
    """
    if not isinstance(foreign_key, str) or not foreign_key.strip():
        raise ValueError("OneToManyField requires the child's foreign_key field name")
    target_class = target if isinstance(target, type) else None
    target_name = target_class.__name__ if target_class is not None else str(target).rsplit(".", 1)[-1]
    target_table = (
        target_class.__table__.name if target_class is not None
        else project_object_name(target_name.lower())
    )

    def resolve_target():
        matches = [
            mapper.class_ for mapper in Model.registry.mappers
            if mapper.local_table.name == target_table
        ]
        if not matches:
            matches = [
                mapper.class_ for mapper in Model.registry.mappers
                if mapper.class_.__module__ == OneToManyField.__module__
                and mapper.class_.__name__ == target_name
            ]
        if len(matches) == 1:
            return matches[0]
        raise LookupError(f"Could not uniquely resolve OneToManyField target {target_name!r}")

    return relationship(
        target_class or resolve_target,
        back_populates=back_populates,
        foreign_keys=lambda: [getattr(target_class or resolve_target(), foreign_key)],
    )


class _ManyRelatedSet(set):
    """Set-like SQLAlchemy relationship collection with list-style all()."""

    def all(self):
        return list(self)

    def set(self, values):
        self.clear()
        self.update(values)
        return self


def ManyToManyField(
    target,
    *,
    table_name: str | None = None,
    back_populates: str | None = None,
    related_name: str | None = None,
    blank: bool = True,
):
    """Declare a many-to-many relationship with an inferred association table.

    ``target`` may be a model class or its class name. By default the join
    table is named ``<source_table>_<field_name>`` and is included in model
    metadata so Alembic can migrate it.
    """
    if not isinstance(blank, bool):
        raise TypeError("blank must be a boolean")
    if related_name is not None:
        if not isinstance(related_name, str) or not related_name.strip():
            raise ValueError("related_name must be a non-empty string")
        if back_populates is not None:
            raise ValueError("Pass either related_name or back_populates, not both")
        related_name = related_name.strip()

    field_holder = {}

    def make_relationship(cls):
        field_name = next(
            (name for name, value in cls.__dict__.items() if value is field_holder["attribute"]),
            None,
        )
        if field_name is None:
            raise RuntimeError("Could not determine ManyToManyField name")

        target_class = target if isinstance(target, type) else None
        target_name = target_class.__name__ if target_class is not None else str(target).rsplit(".", 1)[-1]
        target_table = (
            target_class.__table__.name
            if target_class is not None
            else project_object_name(target_name.lower())
        )
        source_table = project_object_name(cls.__tablename__)
        association_name = project_object_name(
            table_name or f"{source_table}_{field_name}"
        )
        association = cls.metadata.tables.get(association_name)
        if association is None:
            source_pk = next((
                value.column for name, value in cls.__dict__.items()
                if name != field_name and isinstance(value, MappedColumn)
                and getattr(value.column, "primary_key", False)
            ), None)
            source_pk_name = source_pk.name if source_pk is not None and source_pk.name else next((
                name for name, value in cls.__dict__.items()
                if name != field_name and isinstance(value, MappedColumn)
                and getattr(value.column, "primary_key", False)
            ), "id")
            source_pk_type = source_pk.type if source_pk is not None else Integer
            target_table_obj = cls.metadata.tables.get(target_table)
            target_pk = (
                next(iter(target_table_obj.primary_key.columns))
                if target_table_obj is not None
                else None
            )
            if source_table == target_table:
                target_pk_name = source_pk_name
                target_pk_type = source_pk_type
            else:
                target_pk_name = target_pk.name if target_pk is not None else "id"
                target_pk_type = target_pk.type if target_pk is not None else Integer
            if source_table == target_table:
                source_column, target_column = f"{field_name}_source_id", f"{field_name}_target_id"
            else:
                source_key = source_pk_name
                target_key = target_pk_name
                source_column = f"{source_table}_{source_key}"
                target_column = f"{target_table}_{target_key}"
            association = Table(
                association_name,
                cls.metadata,
                Column(source_column, source_pk_type, ForeignKey(f"{source_table}.{source_pk_name}", ondelete="CASCADE"), primary_key=True),
                Column(
                    target_column,
                    target_pk_type,
                    ForeignKey(f"{target_table}.{target_pk_name}", ondelete="CASCADE"),
                    primary_key=True,
                ),
            )
        # Resolve string targets by their namespaced table at mapper setup time.
        # Module strings are still ambiguous when one module is a suffix of
        # another (for example ``app.models`` and ``games.app.models``).
        def resolve_relationship_target():
            matches = [
                mapper.class_ for mapper in cls.registry.mappers
                if mapper.local_table.name == target_table
            ]
            if len(matches) == 1:
                return matches[0]
            if not matches:
                # Preserve support for forward references where the target
                # model is declared after this model in the same module.
                matches = [
                    mapper.class_ for mapper in cls.registry.mappers
                    if mapper.class_.__module__ == cls.__module__
                    and mapper.class_.__name__ == target_name
                ]
                if len(matches) == 1:
                    return matches[0]
            raise LookupError(
                f"Could not uniquely resolve ManyToManyField target {target_name!r} "
                f"for table {target_table!r}"
            )

        relationship_target = target_class or resolve_relationship_target
        relationship_options = {
            "secondary": association,
            "back_populates": back_populates,
            "collection_class": _ManyRelatedSet,
        }
        if related_name is not None:
            relationship_options["back_populates"] = None
            relationship_options["backref"] = backref(
                related_name, collection_class=_ManyRelatedSet
            )
        return relationship(relationship_target, **relationship_options)

    attribute = declared_attr(make_relationship)
    field_holder["attribute"] = attribute
    return attribute


# Shared persistent key/value table for stateful security features. It is part
# of normal model metadata so `python lenora.py migration` manages its lifecycle.
SECURITY_STORE_TABLE = Table(
    project_object_name("lenapi_security_store"),
    Model.metadata,
    Column("key", String(64), primary_key=True),
    Column("value", Text, nullable=True),
    Column("expires_at", Float, nullable=True, index=True),
)

# Maps stable external provider subjects to framework users for SocialAuth.
# This table is framework-owned and included in normal migrations.
SOCIAL_ACCOUNT_TABLE = Table(
    project_object_name("lenapi_social_accounts"),
    Model.metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("provider", String(32), nullable=False),
    Column("subject", String(255), nullable=False),
    Column("user_id", ForeignKey(f"{project_object_name('user')}.id", ondelete="CASCADE"), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    UniqueConstraint("provider", "subject", name=project_object_name("uq_lenapi_social_provider_subject")),
)

# Persistent background jobs are filtered from ordinary migrations. The
# background-worker CLI command opts this table into migration when requested.
BACKGROUND_JOBS_TABLE = Table(
    project_object_name("lenapi_background_jobs"),
    Model.metadata,
    Column("job_id", String(36), primary_key=True),
    Column("task_name", String(200), nullable=False, index=True),
    Column("payload", JSON, nullable=False),
    Column("status", String(16), nullable=False, index=True),
    Column("attempts", Integer, nullable=False, default=0),
    Column("available_at", Float, nullable=False, index=True),
    Column("locked_until", Float, nullable=True),
    Column("last_error", Text, nullable=True),
    Column("created_at", Float, nullable=False),
    Column("completed_at", Float, nullable=True),
)


class User(Model):
    """Framework-provided user table, included in every project's metadata."""

    username = StringField(max_length=120, unique=True)
    email = EmailField(max_length=254, unique=True, nullable=True)
    first_name = StringField(max_length=150, default="")
    last_name = StringField(max_length=150, default="")
    password = StringField(max_length=255)
    api_key = StringField(max_length=64, unique=True, nullable=True)


class AdminUser(Model):
    """Framework-owned administrator account for private docs and admin UI."""

    __tablename__ = "admin_user"

    username = StringField(max_length=120, unique=True, nullable=False)
    email = EmailField(max_length=254, unique=True, nullable=False)
    password = StringField(max_length=255, nullable=False)
    created_at = FloatField(default=0.0, nullable=False)
    is_superuser = BooleanField(default=False, nullable=False, server_default=false())
    permissions = TextField(default="{}", nullable=True)


class SuspiciousIP(Model):
    """Framework-owned directory of IP addresses flagged by the application."""

    __tablename__ = "lenapi_suspicious_ips"

    ip_address = IPField(unique=True, nullable=False)
    reason = StringField(max_length=500, default="", nullable=False)
    risk_score = IntegerField(default=100, nullable=False)
    is_active = BooleanField(default=True, nullable=False)
    created_at = DateTimeField(auto_add_now=True, nullable=False)
    expires_at = DateTimeField(nullable=True)


ADMIN_SESSION_TABLE = Table(
    project_object_name("lenapi_admin_sessions"),
    Model.metadata,
    Column(
        "session_hash",
        String(64),
        primary_key=True,
    ),
    Column(
        "admin_user_id",
        Integer,
        ForeignKey(f"{project_object_name('admin_user')}.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column("expires_at", Float, nullable=False, index=True),
)
