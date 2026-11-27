# KO1 in ProVerif

A symbolic model of the KO1 ceremony for N = 3, tree `((1,2),3)`. What it models, what it leaves out and what each result means: [KO1-CRYPTO.md](../KO1-CRYPTO.md), section 11.

| File | Contents |
|---|---|
| `ko1.pvl` | The library: primitives, the module API offered to a dishonest host, the honest seat, the ceremony |
| `ko1-*.pv` | One scenario per file: which seats the attacker holds, which firmware, what is asked |
| `run.sh` | Runs every scenario and compares each result with the expected one; exit 1 on any mismatch |

Run:

```sh
./proverif/run.sh                    # all: ko1-pair about 16 min, the fingerprint control about 12 min,
                                     # ko1-pair-f1 had not ended after 70 min (KO1-CRYPTO.md, section 11)
./proverif/run.sh ko1-insider        # one
PROVERIF=/path/to/proverif ./proverif/run.sh
```

ProVerif 2.05: `opam install proverif.2.05`. Alternatively, build it from the source tarball with OCaml: `./build -nointeract`. The CI recipe of encedo-chat (`.github/workflows/proverif.yml`) works as is.
