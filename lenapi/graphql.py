"""Optional GraphQL integration backed by ``graphql-core``.

Install it with ``python -m pip install 'lenapi[graphql]'``. Define schemas
with the GraphQL types re-exported here, then include ``GraphQLRouter(schema)``
on a LenAPI application or router.
"""

from __future__ import annotations

import json
from typing import Any, Callable

try:
    from graphql import (
        GraphQLArgument,
        GraphQLBoolean,
        GraphQLError,
        GraphQLField,
        GraphQLFloat,
        GraphQLID,
        GraphQLInputField,
        GraphQLInputObjectType,
        GraphQLInt,
        GraphQLList,
        GraphQLNonNull,
        GraphQLObjectType,
        GraphQLScalarType,
        GraphQLSchema,
        GraphQLString,
        GraphQLUnionType,
        ExecutionResult,
        get_operation_ast,
        graphql as execute_graphql,
        parse,
    )
    from graphql.language import OperationType
except ImportError as exc:  # pragma: no cover - depends on optional installation
    raise ImportError(
        "GraphQL support requires the optional dependency. Install it with "
        "`python -m pip install 'lenapi[graphql]'`."
    ) from exc

from .application import Router
from .request import Request
from .response import HTTPException, JSONResponse


class GraphQLRouter:
    """Expose a ``graphql-core`` schema through a LenAPI HTTP router.

    The endpoint accepts GraphQL JSON POST requests and query-only GET
    requests. ``context_value`` may be a value or a sync/async callable which
    receives the current LenAPI ``Request``. If omitted, the request itself is
    the GraphQL context.
    """

    def __init__(
        self,
        schema: GraphQLSchema,
        *,
        path: str = "/graphql",
        context_value: Any = None,
    ) -> None:
        if not isinstance(schema, GraphQLSchema):
            raise TypeError("schema must be a graphql-core GraphQLSchema")
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError("GraphQL path must be an absolute path, such as '/graphql'")
        self.schema = schema
        self.path = path
        self.context_value = context_value
        self.router = Router()
        self.router.route(path, methods=("GET", "POST"), include_in_schema=False)(self.handle)

    async def _context(self, request: Request) -> Any:
        value = self.context_value
        if value is None:
            return request
        if callable(value):
            value = value(request)
            if hasattr(value, "__await__"):
                value = await value
        return value

    async def handle(self, request: Request) -> JSONResponse:
        if request.method.upper() == "GET":
            params = request.query_params
            source = params.get("query")
            if not isinstance(source, str) or not source.strip():
                raise HTTPException(400, "A GraphQL query parameter is required")
            operation_name = params.get("operationName")
            raw_variables = params.get("variables")
            try:
                variables = json.loads(raw_variables) if isinstance(raw_variables, str) else None
                operation = get_operation_ast(parse(source), operation_name)
            except (GraphQLError, json.JSONDecodeError, TypeError) as exc:
                raise HTTPException(400, "Invalid GraphQL request") from exc
            if operation is not None and operation.operation is not OperationType.QUERY:
                raise HTTPException(405, "GraphQL mutations must use POST")
            if variables is not None and not isinstance(variables, dict):
                raise HTTPException(400, "GraphQL variables must be a JSON object")
            payload = {
                "query": source,
                "operationName": operation_name,
                "variables": variables,
            }
        else:
            try:
                payload = await request.json()
            except HTTPException as exc:
                raise HTTPException(400, "GraphQL POST body must be valid JSON") from exc
            if not isinstance(payload, dict):
                raise HTTPException(400, "GraphQL POST body must be a JSON object")
            source = payload.get("query")
            if not isinstance(source, str) or not source.strip():
                raise HTTPException(400, "GraphQL POST body requires a query string")
            operation_name = payload.get("operationName")
            variables = payload.get("variables")
            if variables is not None and not isinstance(variables, dict):
                raise HTTPException(400, "GraphQL variables must be a JSON object")

        result = await execute_graphql(
            self.schema,
            source,
            context_value=await self._context(request),
            variable_values=variables,
            operation_name=operation_name,
        )
        return JSONResponse(result.formatted)


__all__ = [
    "GraphQLArgument", "GraphQLBoolean", "GraphQLError", "GraphQLField",
    "GraphQLFloat", "GraphQLID", "GraphQLInputField", "GraphQLInputObjectType",
    "GraphQLInt", "GraphQLList", "GraphQLNonNull", "GraphQLObjectType",
    "GraphQLScalarType", "GraphQLSchema", "GraphQLString", "GraphQLUnionType",
    "ExecutionResult", "GraphQLRouter", "get_operation_ast", "parse",
]
