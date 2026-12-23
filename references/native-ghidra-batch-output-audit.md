# Native Ghidra batch output audit

`scripts/audit_native_batch_outputs.py` independently re-reads each selected source file and every output path declared for that entry in a `toolkit-native-ghidra-batch-v1` manifest. It compares source/output size and SHA-256 with the worker's recorded values, then writes a compact audit JSON with manifest and auditor hashes, source verification, output counts, observed byte totals, and mismatch/unreadable details.

```powershell
python C:\Users\ad565\.gemini\config\skills\desktop-app-toolkit\scripts\audit_native_batch_outputs.py `
  --manifest "D:\AutoCAD2027_unpacked\phase1_native_output_rehash_inputs_v1_20261222\worker_01.manifest.json" `
  --entry "AecBase.dbx" `
  --manifest "D:\AutoCAD2027_unpacked\phase1_native_output_rehash_inputs_v1_20261222\worker_02.manifest.json" `
  --entry "acdb26.dll" `
  --output "D:\AutoCAD2027_unpacked\phase1_native_output_rehash_v2_20261222.json"
```

This checks the selected source bytes and output bytes already listed by the worker. It does not promote a worker's `partial` status, prove that all outputs were declared, or establish semantic/decompilation completeness. Keep the original manifest status and all unavailable functions in the evidence report.
