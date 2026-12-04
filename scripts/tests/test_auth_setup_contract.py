"""The AAL1 setup exception cannot evolve into business/tenant authority."""
import copy
import pathlib
import runpy
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
validator = runpy.run_path(str(ROOT / "scripts" / "validate-contracts.py"))


class AuthSetupContractTests(unittest.TestCase):
    def setUp(self):
        self.document = validator["load_document"](ROOT / "contracts/openapi/public-v1.yaml")

    def test_current_closed_setup_contract(self):
        validator["validate_auth_setup_contract"](self.document)
        self.assertEqual("1.3.0", self.document["info"]["version"])

    def test_no_mutation_cookie_api_key_tenant_or_token_projection(self):
        for mutation in ("post", "cookie", "api_key", "tenant", "body", "created", "token", "extra"):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(self.document)
                route = changed["paths"]["/v1/auth/setup"]
                operation = route["get"]
                schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
                if mutation == "post":
                    route["post"] = route.pop("get")
                elif mutation in ("cookie", "api_key"):
                    operation["security"] = [{"bffSessionAuth" if mutation == "cookie" else "apiKeyAuth": []}]
                elif mutation == "tenant":
                    operation["parameters"].append({"name": "X-Tenant-Id", "in": "header"})
                elif mutation == "body":
                    operation["requestBody"] = {}
                elif mutation == "created":
                    operation["responses"]["201"] = {"description": "session minted"}
                elif mutation == "token":
                    schema["properties"]["access_token"] = {"type": "string"}
                else:
                    schema["additionalProperties"] = True
                with self.assertRaises(validator["ContractFailure"]):
                    validator["validate_auth_setup_contract"](changed)


if __name__ == "__main__":
    unittest.main()
