"""Optional SOAP 1.1 integration for LenAPI.

Install it with ``python -m pip install 'lenapi[soap]'``. This module offers a
small document/literal SOAP service for scalar operation parameters and
results. XML parsing uses defusedxml to reject unsafe entity declarations.
"""

from __future__ import annotations

import inspect
from typing import Any, Callable, get_type_hints
from xml.etree import ElementTree as ET

try:
    from defusedxml import ElementTree as SafeET
    from defusedxml.common import DefusedXmlException
except ImportError as exc:  # pragma: no cover - depends on optional installation
    raise ImportError(
        "SOAP support requires the optional dependency. Install it with "
        "`python -m pip install 'lenapi[soap]'`."
    ) from exc

from .application import Router
from .request import Request
from .response import HTTPException, Response


SOAP11_NS = "http://schemas.xmlsoap.org/soap/envelope/"
WSDL_NS = "http://schemas.xmlsoap.org/wsdl/"
WSDL_SOAP_NS = "http://schemas.xmlsoap.org/wsdl/soap/"
XSD_NS = "http://www.w3.org/2001/XMLSchema"

ET.register_namespace("soap", SOAP11_NS)
ET.register_namespace("wsdl", WSDL_NS)
ET.register_namespace("soapwsdl", WSDL_SOAP_NS)
ET.register_namespace("xsd", XSD_NS)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xsd_type(annotation: Any) -> str:
    mapping = {int: "xsd:int", float: "xsd:double", bool: "xsd:boolean"}
    if annotation in (dict, list, tuple):
        return "xsd:anyType"
    return mapping.get(annotation, "xsd:string")


def _convert(text: str | None, annotation: Any, field: str) -> Any:
    if annotation in (inspect.Parameter.empty, Any, str):
        return text or ""
    if annotation is int:
        try:
            return int(text or "")
        except ValueError as exc:
            raise ValueError(f"SOAP field '{field}' must be an integer") from exc
    if annotation is float:
        try:
            return float(text or "")
        except ValueError as exc:
            raise ValueError(f"SOAP field '{field}' must be a number") from exc
    if annotation is bool:
        value = (text or "").strip().lower()
        if value in {"true", "1"}:
            return True
        if value in {"false", "0"}:
            return False
        raise ValueError(f"SOAP field '{field}' must be true or false")
    return text or ""


def _append_value(parent: ET.Element, name: str, value: Any) -> None:
    child = ET.SubElement(parent, name)
    if value is None:
        return
    if isinstance(value, dict):
        for key, nested in value.items():
            _append_value(child, str(key), nested)
    elif isinstance(value, (list, tuple)):
        for nested in value:
            _append_value(child, "item", nested)
    elif isinstance(value, bool):
        child.text = "true" if value else "false"
    else:
        child.text = str(value)


class SOAPService:
    """Register SOAP operations and expose a POST endpoint plus WSDL document.

    Use ``@service.operation`` on sync or async functions. SOAP arguments are
    scalar ``str``, ``int``, ``float``, or ``bool`` values described by the
    function signature. Results appear under ``<return>``; dicts and sequences
    are serialized as nested XML elements and described as ``xsd:anyType``.
    """

    def __init__(self, name: str, *, target_namespace: str) -> None:
        if not isinstance(name, str) or not name.isidentifier():
            raise ValueError("SOAP service name must be a valid identifier")
        if not isinstance(target_namespace, str) or not target_namespace.startswith(("https://", "http://")):
            raise ValueError("target_namespace must be an absolute HTTP or HTTPS URI")
        self.name = name
        self.target_namespace = target_namespace
        self.operations: dict[str, Callable[..., Any]] = {}

    def operation(self, function: Callable[..., Any]) -> Callable[..., Any]:
        """Register a SOAP operation using the function's name and signature."""
        if not callable(function):
            raise TypeError("SOAP operation must be callable")
        if function.__name__ in self.operations:
            raise ValueError(f"SOAP operation '{function.__name__}' is already registered")
        parameters = inspect.signature(function).parameters
        if any(p.kind not in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY) for p in parameters.values()):
            raise TypeError("SOAP operations must use named scalar parameters")
        self.operations[function.__name__] = function
        return function

    def router(self, *, path: str = "/soap") -> Router:
        """Create a LenAPI router serving SOAP requests and ``?wsdl``."""
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError("SOAP path must be an absolute path, such as '/soap'")
        router = Router()

        @router.route(path, methods=("GET", "POST"), include_in_schema=False)
        async def endpoint(request: Request):
            if request.method.upper() == "GET":
                if "wsdl" not in request.query_params:
                    raise HTTPException(405, "Use POST for SOAP requests or GET ?wsdl for the service description")
                document = self._wsdl(path)
                return Response(document, media_type="text/xml; charset=utf-8")
            return await self._handle(request)

        return router

    def _wsdl(self, path: str) -> bytes:
        tns = self.target_namespace
        root = ET.Element(
            f"{{{WSDL_NS}}}definitions",
            {"name": self.name, "targetNamespace": tns},
        )
        schema = ET.SubElement(
            ET.SubElement(root, f"{{{WSDL_NS}}}types"),
            f"{{{XSD_NS}}}schema",
            {"targetNamespace": tns, "elementFormDefault": "qualified"},
        )
        for op_name, function in self.operations.items():
            signature = inspect.signature(function)
            try:
                hints = get_type_hints(function)
            except (NameError, TypeError):
                hints = {}
            request_element = ET.SubElement(schema, f"{{{XSD_NS}}}element", {"name": op_name})
            sequence = ET.SubElement(ET.SubElement(request_element, f"{{{XSD_NS}}}complexType"), f"{{{XSD_NS}}}sequence")
            for param_name, parameter in signature.parameters.items():
                ET.SubElement(sequence, f"{{{XSD_NS}}}element", {
                    "name": param_name,
                    "type": _xsd_type(hints.get(param_name, parameter.annotation)),
                    "minOccurs": "0" if parameter.default is not inspect.Parameter.empty else "1",
                })
            response_name = f"{op_name}Response"
            response_element = ET.SubElement(schema, f"{{{XSD_NS}}}element", {"name": response_name})
            response_seq = ET.SubElement(ET.SubElement(response_element, f"{{{XSD_NS}}}complexType"), f"{{{XSD_NS}}}sequence")
            return_type = hints.get("return", signature.return_annotation)
            if return_type not in (inspect.Signature.empty, None, type(None)):
                ET.SubElement(response_seq, f"{{{XSD_NS}}}element", {
                    "name": "return", "type": _xsd_type(return_type), "minOccurs": "0",
                })
            for message_name, element_name in ((op_name + "Input", op_name), (op_name + "Output", response_name)):
                message = ET.SubElement(root, f"{{{WSDL_NS}}}message", {"name": message_name})
                ET.SubElement(message, f"{{{WSDL_NS}}}part", {"name": "parameters", "element": f"tns:{element_name}"})

        port_type = ET.SubElement(root, f"{{{WSDL_NS}}}portType", {"name": f"{self.name}PortType"})
        for op_name in self.operations:
            op = ET.SubElement(port_type, f"{{{WSDL_NS}}}operation", {"name": op_name})
            ET.SubElement(op, f"{{{WSDL_NS}}}input", {"message": f"tns:{op_name}Input"})
            ET.SubElement(op, f"{{{WSDL_NS}}}output", {"message": f"tns:{op_name}Output"})

        binding = ET.SubElement(root, f"{{{WSDL_NS}}}binding", {"name": f"{self.name}Binding", "type": f"tns:{self.name}PortType"})
        ET.SubElement(binding, f"{{{WSDL_SOAP_NS}}}binding", {"style": "document", "transport": "http://schemas.xmlsoap.org/soap/http"})
        for op_name in self.operations:
            op = ET.SubElement(binding, f"{{{WSDL_NS}}}operation", {"name": op_name})
            ET.SubElement(op, f"{{{WSDL_SOAP_NS}}}operation", {"soapAction": f"{tns.rstrip('/')}/{op_name}", "style": "document"})
            for direction in ("input", "output"):
                body = ET.SubElement(ET.SubElement(op, f"{{{WSDL_NS}}}{direction}"), f"{{{WSDL_SOAP_NS}}}body")
                body.set("use", "literal")

        service = ET.SubElement(root, f"{{{WSDL_NS}}}service", {"name": self.name})
        port = ET.SubElement(service, f"{{{WSDL_NS}}}port", {"name": f"{self.name}Port", "binding": f"tns:{self.name}Binding"})
        ET.SubElement(port, f"{{{WSDL_SOAP_NS}}}address", {"location": path})
        root.set("xmlns:tns", tns)
        return ET.tostring(root, encoding="utf-8", xml_declaration=True)

    async def _handle(self, request: Request) -> Response:
        try:
            root = SafeET.fromstring(await request.body())
            if root.tag != f"{{{SOAP11_NS}}}Envelope":
                raise ValueError("SOAP Envelope is missing")
            body = next((child for child in root if _local_name(child.tag) == "Body"), None)
            operation_node = next(iter(body), None) if body is not None else None
            if operation_node is None:
                raise ValueError("SOAP Body is missing an operation")
            name = _local_name(operation_node.tag)
            function = self.operations.get(name)
            if function is None:
                raise ValueError(f"Unknown SOAP operation '{name}'")
            signature = inspect.signature(function)
            try:
                hints = get_type_hints(function)
            except (NameError, TypeError):
                hints = {}
            children = {_local_name(child.tag): child.text for child in operation_node}
            kwargs: dict[str, Any] = {}
            for param_name, parameter in signature.parameters.items():
                if param_name not in children:
                    if parameter.default is inspect.Parameter.empty:
                        raise ValueError(f"SOAP field '{param_name}' is required")
                    continue
                kwargs[param_name] = _convert(children[param_name], hints.get(param_name, parameter.annotation), param_name)
            result = function(**kwargs)
            if inspect.isawaitable(result):
                result = await result
            envelope = ET.Element(f"{{{SOAP11_NS}}}Envelope")
            response_body = ET.SubElement(envelope, f"{{{SOAP11_NS}}}Body")
            response_node = ET.SubElement(response_body, f"{{{self.target_namespace}}}{name}Response")
            if result is not None:
                if isinstance(result, dict):
                    _append_value(response_node, "return", result)
                elif isinstance(result, (list, tuple)):
                    _append_value(response_node, "return", result)
                else:
                    _append_value(response_node, "return", result)
            return Response(ET.tostring(envelope, encoding="utf-8", xml_declaration=True), media_type="text/xml; charset=utf-8")
        except (DefusedXmlException, ET.ParseError, UnicodeDecodeError, ValueError, TypeError) as exc:
            return self._fault(str(exc))

    @staticmethod
    def _fault(message: str) -> Response:
        envelope = ET.Element(f"{{{SOAP11_NS}}}Envelope")
        body = ET.SubElement(envelope, f"{{{SOAP11_NS}}}Body")
        fault = ET.SubElement(body, "Fault")
        ET.SubElement(fault, "faultcode").text = "soap:Client"
        ET.SubElement(fault, "faultstring").text = message
        return Response(ET.tostring(envelope, encoding="utf-8", xml_declaration=True), status_code=500, media_type="text/xml; charset=utf-8")


__all__ = ["SOAPService"]
