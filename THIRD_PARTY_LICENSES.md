# Third-party components & licences

SYNDRAKON's engines are built on open-source projects, vendored as git submodules
under `vendor/` and driven over their own APIs/CLIs — SYNDRAKON does not copy or
re-implement their source. Each component keeps its own licence and copyright.
This file exists to satisfy those licences' attribution requirements (MIT, Apache-2.0
and AGPL-3.0 all require that notices be preserved); it is the single place where the
underlying projects are named.

| SYNDRAKON engine | Upstream project | Licence |
|---|---|---|
| DRAKE  | `vxcontrol/pentagi`          | see upstream LICENSE |
| TALON  | `usestrix/strix`             | Apache-2.0 |
| AUGUR  | `samugit83/redamon`          | MIT |
| WRAITH | `jiwoochris/artex-global` (alt: `RuoJi6/ARTEX`) | **AGPL-3.0** |
| ORACLE | `Stanford-Trinity/ARTEMIS`   | see upstream LICENSE |

Each submodule ships its own full LICENSE file under `vendor/<engine>/`. Retain those
files and this attribution in any distribution.

Pinned upstream versions (reproducible builds) are recorded in
[`vendor/ENGINES.lock`](vendor/ENGINES.lock).

---

## ⚠️ AGPL-3.0 obligation (WRAITH)

WRAITH's upstream is licensed under **AGPL-3.0**, a strong copyleft licence. Keeping it
as a separate submodule invoked over its network API preserves separation between the
Apache-2.0 orchestration layer and the AGPL work. However, if you build a **combined or
derived work** that incorporates its source, or **offer such a combined work to users
over a network**, the AGPL's terms apply to that combined work — including the obligation
to make the **corresponding source available to those users**. White-labeling does not
remove this obligation.

**If you require a fully proprietary product with no AGPL obligation**, disable/replace
the WRAITH engine: remove `wraith` from `adapters.enabled` in `config/syndrakon.yaml`,
drop its submodule, and (optionally) substitute an engine under a permissive licence.
Its dual-graph / traffic-capture capabilities can be approximated by DRAKE + AUGUR.

Obtain legal advice before distributing or operating a combined service.

---

## Removed-upstream note (WRAITH)

The original upstream of WRAITH (`Autumn-27/ARTEX`) was taken down by its author on
8 October 2026. WRAITH therefore vendors a surviving maintained edition
(`jiwoochris/artex-global`); `RuoJi6/ARTEX` is an alternative. Verify the provenance and
licence of any fork before use.
