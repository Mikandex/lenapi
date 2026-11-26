"""Smoke tests for the optional GraphQL and SOAP adapters."""

import asyncio
import json

import pytest

graphql = pytest.importorskip("lenapi.graphql")
soap = pytest.importorskip("lenapi.soap")
from lenapi.response import HTTPException


class RequestStub:
    def __init__(self, *, method="POST", payload=None, query_params=None, body=b""):
        self.method = method
        self.query_params = query_params or {}
        self._payload = payload
        self._body = body

    async def json(self):
        return self._payload

    async def body(self):
        return self._body


def test_graphql_post_query_and_mutation_and_get_policy():
    query_type = graphql.GraphQLObjectType(
        "Query",
        {"hello": graphql.GraphQLField(graphql.GraphQLString, resolve=lambda *_: "world")},
    )
    mutation_type = graphql.GraphQLObjectType(
        "Mutation",
        {"echo": graphql.GraphQLField(
            graphql.GraphQLString,
            args={"value": graphql.GraphQLArgument(graphql.GraphQLString)},
            resolve=lambda _root, _info, value: value,
        )},
    )
    router = graphql.GraphQLRouter(graphql.GraphQLSchema(query=query_type, mutation=mutation_type))

    query_response = asyncio.run(router.handle(RequestStub(payload={"query": "{ hello }"})))
    assert json.loads(query_response.body) == {"data": {"hello": "world"}}

    mutation_response = asyncio.run(
        router.handle(RequestStub(payload={"query": 'mutation { echo(value: "ok") }'}))
    )
    assert json.loads(mutation_response.body) == {"data": {"echo": "ok"}}

    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(router.handle(RequestStub(
            method="GET", query_params={"query": 'mutation { echo(value: "no") }'}
        )))
    assert exc_info.value.status_code == 405


def test_soap_operation_wsdl_and_unsafe_xml_rejection():
    service = soap.SOAPService("Echo", target_namespace="https://example.test/echo")

    @service.operation
    def echo(message: str) -> str:
        return message

    wsdl = service._wsdl("/soap")
    assert b"echoInput" in wsdl
    assert b"https://example.test/echo" in wsdl

    envelope = (
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:tns="https://example.test/echo"><soap:Body>'
        '<tns:echo><tns:message>hello</tns:message></tns:echo>'
        '</soap:Body></soap:Envelope>'
    ).encode()
    response = asyncio.run(service._handle(RequestStub(body=envelope)))
    assert response.status_code == 200
    assert b"hello" in response.body

    unsafe = b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>'
    rejected = asyncio.run(service._handle(RequestStub(body=unsafe)))
    assert rejected.status_code == 500
    assert b"soap:Client" in rejected.body
