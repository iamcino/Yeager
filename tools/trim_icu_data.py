#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rebuild crates/icu-segmenter-data: ICU4X's segmenter data without its
dictionaries. Stdlib only.

Slint breaks lines with icu_segmenter, which brings word lists for Chinese,
Japanese, Thai, Lao, Khmer and Burmese: 3 MB of yeager.exe for languages the
interface does not have. ICU4X asks for them by name and does without when
they are missing, so the copy here answers "not found". Every other table is
the original, byte for byte. Text in those languages still shows; a long run
of it may break at other places.

  trim_icu_data.py          rebuild for the version in Cargo.lock
  trim_icu_data.py --check  fail when the build no longer uses the copy

Cargo.toml's [patch.crates-io] puts the copy in place. When icu_segmenter
moves on to data the copy is too old for, Cargo quietly takes the full crate
again: --check catches that, and deps.yml rebuilds the copy.
"""
import hashlib
import io
import json
import re
import shutil
import sys
import tarfile
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "icu_segmenter_data"
DEST = ROOT / "crates" / "icu-segmenter-data"
DROPPED = {
    "segmenter_dictionary_auto_v2": "SegmenterDictionaryAutoV2",
    "segmenter_dictionary_extended_v2": "SegmenterDictionaryExtendedV2",
    "segmenter_lstm_auto_v1": "SegmenterLstmAutoV1",
}
KEPT_FILES = ("Cargo.toml", "LICENSE", "build.rs", "src/lib.rs")

EMPTY = """// Emptied by tools/trim_icu_data.py
#[doc(hidden)]
#[macro_export]
macro_rules! __impl_@name@ {
    ($ provider : ty) => {
        const _: () = <$provider>::MUST_USE_MAKE_PROVIDER_MACRO;
        impl icu_provider::DataProvider<icu::segmenter::provider::@type@> for $provider {
            fn load(&self, req: icu_provider::DataRequest) -> Result<icu_provider::DataResponse<icu::segmenter::provider::@type@>, icu_provider::DataError> {
                Err(icu_provider::DataErrorKind::IdentifierNotFound.with_req(<icu::segmenter::provider::@type@ as icu_provider::DataMarker>::INFO, req))
            }
        }
    };
    ($ provider : ty , ITER) => {
        __impl_@name@!($provider);
        impl icu_provider::IterableDataProvider<icu::segmenter::provider::@type@> for $provider {
            fn iter_ids(&self) -> Result<std::collections::BTreeSet<icu_provider::DataIdentifierCow<'static>>, icu_provider::DataError> {
                Ok(Default::default())
            }
        }
    };
    ($ provider : ty , DRY) => {};
    ($ provider : ty , DRY , ITER) => {
        __impl_@name@!($provider, ITER);
    };
}
#[doc(inline)]
pub use __impl_@name@ as impl_@name@;
"""


def locked():
    """(version, whether it is the copy) for each entry in Cargo.lock."""
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    return [(p["version"], "source" not in p) for p in lock["package"] if p["name"] == NAME]


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "trim-icu-data"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def rebuild(version):
    index = fetch(f"https://index.crates.io/ic/u_/{NAME}").decode().splitlines()
    checksum = next(e["cksum"] for e in map(json.loads, index) if e["vers"] == version)
    crate = fetch(f"https://static.crates.io/crates/{NAME}/{NAME}-{version}.crate")
    if hashlib.sha256(crate).hexdigest() != checksum:
        sys.exit(f"{NAME} {version}: checksum differs from the index")
    shutil.rmtree(DEST, ignore_errors=True)
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(crate)) as tar:
        for member in tar:
            path = member.name.partition("/")[2]
            if not member.isfile() or not (path in KEPT_FILES or re.fullmatch(r"data/[\w.]+", path)):
                continue
            data = tar.extractfile(member).read()
            table = path.removeprefix("data/").removesuffix(".rs.data")
            if table in DROPPED:
                seen.add(table)
                data = EMPTY.replace("@name@", table).replace("@type@", DROPPED[table]).encode()
            out = DEST / path
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
    if seen != set(DROPPED):
        sys.exit(f"{NAME} {version} no longer has {sorted(set(DROPPED) - seen)}: update DROPPED")
    print(f"{DEST.relative_to(ROOT)}: {NAME} {version} without its dictionaries")


def main():
    entries = locked()
    if sys.argv[1:] == ["--check"]:
        if not entries or not all(copy for _, copy in entries):
            sys.exit(f"the build uses the full {NAME}: run tools/trim_icu_data.py, then cargo update {NAME}")
        print(f"ok: {NAME} {entries[0][0]} is the copy without dictionaries")
    else:
        rebuild(max((v for v, _ in entries), key=lambda v: [int(n) for n in v.split(".")]))


if __name__ == "__main__":
    main()
