# M0 measurements

The numbers behind the decisions in `docs/ARCHITECTURE.md`. Each folder is a small, standalone
project (its own `Cargo.toml` and `Cargo.lock`, not part of the product workspace) that measures
one question, with a `README.md` saying how to run it again and a `RESULTS.md` with what it
measured, on which machine and when.

They are kept in the repository, not thrown away, so that every number in ARCHITECTURE can be
reproduced and checked. None of this code goes into the product: the product is written from
scratch in `crates/` and `app/`, with its own tests.

| Folder | Question |
| --- | --- |
| `toolkit/` | Qt Quick (through cxx-qt) or Slint for the interface: the five tests in `toolkit/SPEC.md` |
| `terminal/` | which terminal emulator core: `alacritty_terminal`, wezterm's, or another |
| `protocols/` | what IronRDP and russh support today, measured against real servers in containers |

Rules for all of them:

- No real host names, addresses, user names or credentials, as everywhere in this repository.
- Test servers run in local rootless containers with throwaway keys and passwords.
- Results say what was measured and what could not be (and why); nothing is estimated and
  written down as measured.
