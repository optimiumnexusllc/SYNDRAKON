# vendor/ — moteurs (sous-modules privés)

Vide tant que `scripts/bootstrap_optimiumnexus.sh` n'a pas créé les miroirs et ajouté les
sous-modules. Après bootstrap, un répertoire par moteur SYNDRAKON :

    vendor/drake   vendor/talon   vendor/augur   vendor/wraith   vendor/oracle

Puis : `git submodule update --init --recursive`.

Les composants tiers sur lesquels reposent ces moteurs, et leurs licences, sont listés dans
[`../THIRD_PARTY_LICENSES.md`](../THIRD_PARTY_LICENSES.md).
