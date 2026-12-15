"""A small JSON-RPC client, standard library only.

Used to read live state for a preflight decision and to cross-check the spec against a
sponsor that is already deployed.
"""

import json
import urllib.request
from typing import Any, Dict, List, Optional


class RpcError(RuntimeError):
    pass


class Rpc:
    def __init__(self, url: str, timeout: float = 30.0):
        self.url = url
        self.timeout = timeout
        self._id = 0

    def call(self, method: str, params: List[Any]) -> Any:
        self._id += 1
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}
        ).encode()
        request = urllib.request.Request(
            self.url, data=payload, headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            body = json.loads(response.read().decode())
        if "error" in body:
            raise RpcError(f"{method}: {body['error']}")
        return body["result"]

    def eth_call(
        self,
        to: str,
        data: str,
        sender: Optional[str] = None,
        gas: int = 3_000_000,
        block: str = "latest",
    ) -> str:
        tx: Dict[str, Any] = {"to": to, "data": data, "gas": hex(gas)}
        if sender:
            tx["from"] = sender
        return self.call("eth_call", [tx, block])
