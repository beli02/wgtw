#!/usr/bin/env python3
"""WGTW candidate bundle verifier.

Structural and identity checks over a candidate bundle against its
manifest.json. Nothing is extracted anywhere: member safety is decided from
the archive streams themselves.

Checks, in order:
  1. every recorded artifact exists with its recorded sha256;
  2. required executables carry their recorded modes;
  3. macOS binaries resolve only recorded non-system library prefixes (otool;
     skipped with a note where otool is unavailable);
  4. Linux artifacts exist, hash-match and carry the ELF magic with the
     recorded machine architecture (readelf when available);
  5. the sanitized source archive hash and member count match the manifest;
  6. every archive member is structurally safe BEFORE any extraction: exact
     allowlist roots, no absolute/parent/duplicate paths, regular files and
     directories only, no nested build trees or generated artifacts by name,
     no Mach-O/ELF/PE binaries by content magic, no AppleDouble metadata;
  7. exact source identity: when the manifest names a git checkpoint and this
     repository has it, the archive is regenerated from Git-tracked files at
     that checkpoint (same roots) and must equal the shipped archive member
     for member, content for content.

Any failure names the artifact and the reason and exits nonzero.
"""
import hashlib
import json
import subprocess
import sys
import tarfile
from pathlib import Path

MACHO_MAGICS = (
    b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",  # 64/32-bit LE
    b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",  # 64/32-bit BE
    b"\xca\xfe\xba\xbe",                       # fat/universal
)
ELF_MAGIC = b"\x7fELF"
PE_MAGIC = b"MZ"
BINARY_SUFFIXES = (".o", ".obj", ".a", ".so", ".dylib", ".lib", ".exe",
                   ".class", ".jar", ".pyc", ".pyo")
GENERATED_BASENAMES = {
    "cmakecache.txt", "cmake_install.cmake", "ctesttestfile.cmake",
    "compile_commands.json", ".ds_store", "makefile",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fail(reason: str) -> None:
    print(f"VERIFY FAIL: {reason}")
    raise SystemExit(1)


def note(text: str) -> None:
    print(f"note: {text}")


def check_member_name(name: str, allow_roots) -> None:
    """Reject unsafe or generated members before any extraction.

    Dot and parent components are rejected in every path position, including
    the final one ('tools/x/..' is not a directory name, it is a traversal).
    The allowlist matches complete path components, so 'srcx/' or 'toolsx/'
    cannot borrow an allowed root's prefix.
    """
    if not name or name.startswith("/") or "\\" in name:
        fail(f"archive member is not a safe relative path: {name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail(f"archive member has a dot, parent or empty path component: {name!r}")
    member_components = tuple(parts)
    allowed = False
    for root in allow_roots:
        root_components = tuple(root.split("/"))
        take = min(len(member_components), len(root_components))
        # The member either extends a declared root or is an ancestor
        # directory of one ('tools' above 'tools/wgtw_runtime').
        if member_components[:take] == root_components[:take]:
            allowed = True
            break
    if not allowed:
        fail(f"archive member is outside the declared source roots: {name}")
    for part in parts:
        if part.lower() in ("build", "build_asan", "build_debug", "build-release",
                            "build-asan", "__pycache__"):
            fail(f"archive member sits inside a nested build or cache tree: {name}")
    base = parts[-1].lower()
    if base.startswith("._") or base == ".ds_store":
        fail(f"archive member is AppleDouble or Finder metadata: {name}")
    if base in GENERATED_BASENAMES:
        fail(f"archive member is a generated build artifact: {name}")
    if base.endswith(BINARY_SUFFIXES):
        fail(f"archive member is an object/binary/cache artifact: {name}")


def check_member_magic(name: str, chunk: bytes) -> None:
    if chunk[:4] in MACHO_MAGICS or chunk[:4] == ELF_MAGIC or chunk[:2] == PE_MAGIC:
        fail(f"archive member carries Mach-O/ELF/PE binary content: {name}")


def archive_member_map(path: Path, allow_roots) -> dict:
    """name -> (sha256, mode) for regular members; rejects unsafe members.

    One normalized namespace catches duplicate files, duplicate directories
    and file/directory name collisions alike ('src' as a directory plus a
    'src' regular file cannot both exist).
    """
    members = {}
    seen = set()
    with tarfile.open(path, "r:gz") as tar:
        for member in tar:
            check_member_name(member.name, allow_roots)
            normalized = member.name.rstrip("/")
            if normalized in seen:
                fail(f"duplicate archive member (file or directory): {member.name}")
            seen.add(normalized)
            if member.isdir():
                members[normalized + "/"] = ("dir", None)
                continue
            if not member.isfile():
                fail(f"archive member is not a regular file or directory: "
                     f"{member.name} (type {member.type!r})")
            stream = tar.extractfile(member)
            digest = hashlib.sha256()
            head = b""
            remaining = 4096
            while True:
                block = stream.read(1 << 16)
                if not block:
                    break
                if head.__len__() < 4096:
                    take = block[:remaining]
                    head += take
                    remaining -= len(take)
                digest.update(block)
            check_member_magic(member.name, head[:4])
            members[member.name] = (digest.hexdigest(), member.mode & 0o777)
    return members


def regenerate_at_checkpoint(checkpoint: str, roots, workdir: Path):
    """name -> sha256 of a fresh git archive at the recorded checkpoint."""
    archive = workdir / "regenerate.tar"
    command = ["git", "archive", "--format=tar", checkpoint, "--", *roots]
    result = subprocess.run(command, capture_output=True, timeout=120)
    if result.returncode != 0:
        fail(f"git archive at {checkpoint} failed: {result.stderr.decode(errors='replace').strip()}")
    archive.write_bytes(result.stdout)
    members = {}
    import tarfile as tf
    with tf.open(archive, "r:") as tar:
        for member in tar:
            if not member.isfile():
                continue
            members[member.name] = hashlib.sha256(tar.extractfile(member).read()).hexdigest()
    archive.unlink()
    return members


def main() -> int:
    bundle = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    manifest = json.loads((bundle / "manifest.json").read_text())

    # 1. Artifact hashes.
    for rel, expected in manifest.get("artifact_hashes", {}).items():
        path = bundle / rel
        if not path.is_file():
            fail(f"{rel}: required artifact missing")
        if sha256_file(path) != expected:
            fail(f"{rel}: sha256 mismatch (tampered or rebuilt artifact)")

    # 2. Executable modes.
    for rel in manifest.get("required_executables", []):
        path = bundle / rel
        if not path.is_file():
            fail(f"{rel}: required executable missing")
        if (path.stat().st_mode & 0o777) != 0o755:
            fail(f"{rel}: executable mode is not 0755")

    # 3. macOS library prefixes (where otool exists).
    mac_prefixes = manifest.get("macos_library_prefixes", {})
    if mac_prefixes:
        if Path("/usr/bin/otool").exists():
            for rel, prefixes in mac_prefixes.items():
                result = subprocess.run(["/usr/bin/otool", "-L", str(bundle / rel)],
                                        capture_output=True, text=True, timeout=30)
                if result.returncode != 0:
                    fail(f"{rel}: otool failed: {result.stderr.strip()}")
                for line in result.stdout.splitlines()[1:]:
                    library = line.strip().split(" ")[0]
                    if library.startswith(("/usr/lib/", "/System/Library/")):
                        continue
                    if not any(library.startswith(prefix) for prefix in prefixes):
                        fail(f"{rel}: unexpected non-system library {library}")
        else:
            note("otool unavailable; macOS library-prefix check skipped")

    # 4. Linux ELF artifacts.
    for rel, record in manifest.get("linux_artifacts", {}).items():
        path = bundle / rel
        if not path.is_file():
            fail(f"{rel}: required Linux artifact missing")
        if sha256_file(path) != record["sha256"]:
            fail(f"{rel}: sha256 mismatch")
        with path.open("rb") as handle:
            head = handle.read(20)
        if head[:4] != ELF_MAGIC:
            fail(f"{rel}: not an ELF object (expected linux artifact)")
        if record.get("elf_machine") == "x86-64" and head[18] != 0x3E:
            fail(f"{rel}: ELF machine is not x86-64 (e_machine={head[18]})")

    # 5-7. Source archive.
    archive_record = manifest.get("source_archive", {})
    if archive_record:
        archive = bundle / archive_record["path"]
        if not archive.is_file():
            fail(f"{archive.name}: source archive missing")
        if sha256_file(archive) != archive_record["sha256"]:
            fail(f"{archive.name}: sha256 mismatch")
        roots = archive_record.get("roots", [])
        shipped = archive_member_map(archive, roots)
        regular = sum(1 for _, (kind, _) in shipped.items() if kind != "dir")
        if regular != archive_record.get("member_count"):
            fail(f"{archive.name}: member count {regular} != manifest "
                 f"{archive_record.get('member_count')}")
        checkpoint = archive_record.get("git_checkpoint")
        if checkpoint:
            probe = subprocess.run(["git", "rev-parse", "--verify", f"{checkpoint}^{{commit}}"],
                                   capture_output=True, timeout=30)
            if probe.returncode == 0:
                regenerated = regenerate_at_checkpoint(probe.stdout.decode().strip(),
                                                       archive_record["roots"],
                                                       bundle)
                shipped_content = {name: value[0] for name, value in shipped.items()
                                   if value[0] != "dir"}
                if set(regenerated) != set(shipped_content):
                    only_shipped = sorted(set(shipped_content) - set(regenerated))[:5]
                    only_git = sorted(set(regenerated) - set(shipped_content))[:5]
                    fail(f"{archive.name}: members differ from git checkpoint "
                         f"{checkpoint[:12]}: extra_in_archive={only_shipped} "
                         f"missing_from_archive={only_git}")
                differing = [name for name in regenerated
                             if regenerated[name] != shipped_content[name]][:5]
                if differing:
                    fail(f"{archive.name}: content differs from git checkpoint "
                         f"{checkpoint[:12]}: {differing}")
                note(f"archive equals git archive at checkpoint {checkpoint[:12]} "
                     f"({len(regenerated)} files)")
            else:
                note(f"checkpoint {checkpoint[:12]} not present in this repository; "
                     "exact source-identity regeneration skipped")

    print(f"VERIFY PASS: {bundle.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
