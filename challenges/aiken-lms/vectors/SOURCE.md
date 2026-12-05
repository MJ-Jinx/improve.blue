# RFC 8554 Appendix F test vectors

`rfc8554-appendix-f.json` holds test cases 1 and 2 of RFC 8554 ("Leighton-Micali Hash-Based Signatures"), Appendix F, as hex strings: `tc1_pk`, `tc1_msg`, `tc1_sig`, `tc2_priv`, `tc2_pk`, `tc2_msg`, `tc2_sig`.

- Source: `https://www.rfc-editor.org/rfc/rfc8554.txt`, text sha256 `d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055`.
- `rfc8554-appendix-f.json` sha256 `9786f71ab1cc897bb938fa547a6eccf4e73a56427daee600fdb7267018b1f777` (the harness test `rfc_vectors_are_appendix_f` checks it).
- To re-extract: save the RFC text as `rfc8554.txt` in this directory, check its sha256, and run `python3 -I extract.py`. It rewrites `rfc8554-appendix-f.json`, which must come out byte-identical. The RFC text itself is not kept in the repository.

## The two cases

- **TC1** is HSS L=2 with `LMS_SHA256_M32_H5` / `LMOTS_SHA256_N32_W8` at both levels. Its signature is at global leaf index 170 (q = 5 in the top tree, q = 10 in the bottom one).
- **TC2** is HSS L=2 with `LMS_SHA256_M32_H10` / `LMOTS_SHA256_N32_W4` above `LMS_SHA256_M32_H5` / `LMOTS_SHA256_N32_W8`. Its signature is at global leaf index 100 (q = 3 in the top tree, q = 4 in the bottom one).

This challenge's contract (`judge/harness/src/iface.rs`): a valid HSS L=1, `LMS_SHA256_M32_H10`, `LMOTS_SHA256_N32_W4` signature returns q; an input that is not a valid RFC 8554 signature of the message under the key returns -1; a signature that is genuinely valid under another RFC 8554 parameter set is outside the contract: no case tests one, and either answer is accepted. That parameter set appears in the RFC only as TC2's top level. Both cases are outside the contract (L=2), and neither is a verify case. They check the judge's own LMS code (hbs-lms and the Python reference in `judge/crosscheck/lms_ref.py`) against the published values. A harness test (`lms_iface.rs`, `the_reference_program_is_a_general_hss_verifier`) also pins that the committed reference program, a general HSS verifier, returns 170 and 100 on them: a fact about that program, not a requirement on submissions.

## No other published vectors

NIST's ACVP server defines LMS signature verification (`LMS-sigVer-1.0`, `LMS-sigVer-SP800-208`), but its published vector files (`usnistgov/ACVP-Server`, `gen-val/json-files`) cover only the SHA-256 M24/N24 parameter sets. There are none for M32 with H5 or H10 and W4 or W8, so none apply here.
