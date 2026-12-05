# The baseline's source

`lib/lms.ak` is the baseline program: a plain RFC 8554 HSS/LMS verifier,
written for clarity, from the challenge spike. `hss_verify(pk, msg, sig)`
returns the signature's global leaf index, or -1 when the signature is not
valid. `lib/lms_tests.ak` holds its six Aiken tests: the RFC 8554 Appendix F
vectors TC1 and TC2, each with an altered message, and two generated
signatures (`aiken check`).

The judge never reads this directory, and CI never builds it: it scores
`../program.flat.hex`. The source is kept so that the program can be
reviewed and rebuilt. With Aiken v1.1.21 and the judge built
(`cd challenges/aiken-lms && ./setup.sh`), from the repository root:

```sh
scripts/dev/build-program.sh challenges/aiken-lms/baseline/src out.hex
```

`out.hex` is then byte-identical to `../program.flat.hex`: 1,852 bytes of
flat, sha256 `631cbb95d7c36e95dbb86f6f70781db1e6f511043cd7286dfdd99124f5e02192`.
`../../reference/program.flat.hex` is the same program.
