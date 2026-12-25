"""Reviewed upstream sources and migration inputs for one target chart."""
from dataclasses import dataclass
import sys


@dataclass(frozen=True)
class Source:
    chart: str
    schema: int
    sha256: str


# Exact public release signed with the trusted key in signing/cosign.pub.
CP12 = "v2.15.5-cp.12"
CP12_COMMIT = "af1c388bf0f049909c588e3d271918f5fbe366cb"
CP12_SHA256 = "37b33daa3c78792d9f8c13bb3974942eb49f4c5d57004e7741a70c50c6136fe8"
CP12_CORE = "e86dd5f534cb9c2e44d28bf7b73e7d47551fc9ace303a5fe69219ef638a7392a"

TARGET = "2.16.0"
DEFAULT = "2.15.5"
SOURCES = {
    "2.15.0": Source("1.19.0", 180, "6b4afcbcb038fbf07a01110e218a61d4d7298b4e90ac46051d8e4ee4505060b3"),
    "2.15.1": Source("1.19.1", 180, "593f47e1ff6cdb58bd571708535ccef436f44ccf842c5f7925cd7b03e827edc1"),
    "2.15.2": Source("1.19.2", 180, "36d8eeb41b4df1aeff18c9af7709110a2fac2194b491d37957822b3359cd5e9a"),
    "2.15.4": Source("1.19.4", 181, "759872bbabaf05524268096b9d551a480d3f6814d13ed08723036e2673859182"),
    "2.15.5": Source("1.19.5", 181, "ee2a33740216ef8bd79f994b6b81fbedf0c64480ff40bb146f83475beffa9eb0"),
    "2.16.0": Source("1.20.0", 190, "6b7caf06c86ea94ef00aa6519769b48f634ecc3375ac68db4af724638bd03ae2"),
}
SQL = {
    181: ("0181_2.15.3_schema.up.sql", "2ab1f709f7f5442c1f3aa7e5a2d2164eeedb0cf84089c5f2d05a515de62153bf"),
    190: ("0190_2.16.0_schema.up.sql", "0ccc3259774c99435b0184f60c5ef04494972d95f10ed4d52fbd5fcbcabc6d1e"),
}
BASE = "https://raw.githubusercontent.com/goharbor/harbor/e69b1bfab9c945cdbddf74d04d19200011108af0"


def inputs(version):
    """Emit a fixed list of output names, cache keys, URLs and SHA-256 digests."""
    if version == "--all":
        # Regression tests use one copy of each SQL file and one chart per release.
        required = list(SOURCES)
    elif version in SOURCES:
        required = [version]
    else:
        sys.exit("Unsupported stock Harbor release")
    for name in required:
        source = SOURCES[name]
        chart = f"harbor-{source.chart}.tgz"
        output = "source.tgz" if version != "--all" or name == DEFAULT else name + ".tgz"
        if name != TARGET:
            yield output, chart, "https://helm.goharbor.io/" + chart, source.sha256
    oldest = min(SOURCES[v].schema for v in required)
    for schema, (name, sha256) in SQL.items():
        if schema > oldest:
            yield f"{schema}.sql", name, f"{BASE}/make/migrations/postgresql/{name}", sha256


if __name__ == "__main__":
    for item in inputs(sys.argv[1]):
        print(*item)
