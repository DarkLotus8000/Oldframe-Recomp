import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.test_pe_imports import export_image

from tools.generate_winapi_bindings import generate, marshal_kind

class WinapiBindingTests(unittest.TestCase):
    def test_unique_metadata_contract_joins_abi(self):
        imported = {"slot": "0x10", "dll": "kernel32.dll", "name": "Thing",
                    "ordinal": None, "delay": False, "references": 3,
                    "sdk_contract": {"convention": "stdcall", "stack_bytes": 4},
                    "fixture_binding": "missing"}
        method = {"module": "KERNEL32.dll", "native_name": "Thing", "owner": "Apis",
                  "return_type": "UInt32", "signature_calling_convention": "Default",
                  "parameters": [{"name": "value", "type": "Windows.Win32.Foundation.HANDLE",
                                  "attributes": "In", "custom_attributes": ["ExampleAttribute"]}]}
        result = generate({"imports_detail": [imported]}, {"methods": [method]})[0]
        self.assertEqual(result["winmd_contract"]["parameters"][0]["marshal"],
                         "guest_pointer_or_handle")
        self.assertEqual(result["sdk_abi"]["stack_bytes"], 4)
        self.assertEqual(result["winmd_contract"]["parameters"][0]["attributes"], "In")
        self.assertEqual(result["winmd_contract"]["signature_calling_convention"], "Default")

    def test_ambiguous_metadata_is_not_adopted(self):
        imported = {"slot": "0x10", "dll": "a.dll", "name": "F", "ordinal": None,
                    "delay": False, "references": 0, "sdk_contract": None,
                    "fixture_binding": "missing"}
        methods = [{"module": "a.dll", "native_name": "F", "owner": "A",
                    "return_type": kind, "parameters": []} for kind in ("UInt32", "Int32")]
        result = generate({"imports_detail": [imported]}, {"methods": methods})[0]
        self.assertIsNone(result["winmd_contract"])
        self.assertEqual(result["winmd_candidates"], 2)

    def test_callback_marshalling(self):
        self.assertEqual(marshal_kind("fnptr[StdCall](UInt32)->Void"), "guest_callback")
        self.assertEqual(marshal_kind("fnptr"), "guest_callback")

    def test_local_ordinal_is_evidence_not_abi(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            image = export_image()
            (root / "bin").mkdir()
            (root / "bin" / "sample.dll").write_bytes(image)
            imported = {"slot": "0x10", "dll": "sample.dll", "name": None, "ordinal": 7,
                        "delay": False, "references": 1, "sdk_contract": None,
                        "fixture_binding": "missing"}
            binding = generate({"imports_detail": [imported]}, {"methods": []}, root)[0]
            self.assertEqual(binding["local_export"]["names"], ["Second"])
            self.assertEqual(Path(binding["local_export"]["relative_path"]), Path("bin/sample.dll"))
            self.assertEqual(binding["local_export"]["dll_sha256"], hashlib.sha256(image).hexdigest())
            self.assertIsNone(binding["sdk_abi"])
            self.assertIsNone(binding["winmd_contract"])
            (root / "sample.dll").write_bytes(image + b"different")
            ambiguous = generate({"imports_detail": [imported]}, {"methods": []}, root)[0]
            self.assertIsNone(ambiguous["local_export"])

    def test_scalar_marshalling(self):
        self.assertEqual(marshal_kind("UInt32"), "scalar")

if __name__ == "__main__":
    unittest.main()
