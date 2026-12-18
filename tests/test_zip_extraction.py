"""``unsafe-archive-extraction`` and ``zipfile``. CPython drops ``..`` components and
absolute prefixes from member names and writes a link member as a plain file, but it
follows a link the destination already holds: ``link/x`` lands where ``link`` points.
An extraction into a directory the function has just created, or a new path below it,
that nothing may have reached before is safe and not reported; any other is.
``tarfile`` and ``shutil.unpack_archive`` are reported either way."""

from __future__ import annotations

import io
import os
import shutil
import stat
import sys
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.source import SourceManager

PLUGINS = Path(__file__).resolve().parent.parent / "src" / "coretrace_python" / "bundled"


def crafted_archive() -> zipfile.ZipFile:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in ("link/written.txt", "../dotdot.txt", "/absolute.txt", "a/../../nested.txt"):
            archive.writestr(name, "x")
        made = zipfile.ZipInfo("made_link")
        made.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(made, "../outside")
    return zipfile.ZipFile(io.BytesIO(buffer.getvalue()))


def extractions(text: str) -> list[tuple[int, str]]:
    findings = engine.check(SourceManager().add_source("app/unpack.py", text), [PLUGINS])
    return [(f.span.start_line, f.message) for f in findings if f.rule_id == "unsafe-archive-extraction"]


def lines(text: str) -> list[int]:
    return [line for line, _ in extractions(text)]


def test_cpython_follows_a_link_the_destination_already_holds(tmp_path: Path) -> None:
    (tmp_path / "outside").mkdir()
    destination = tmp_path / "destination"
    destination.mkdir()
    os.symlink("../outside", destination / "link")

    with crafted_archive() as archive:
        archive.extractall(path=destination)

    assert (tmp_path / "outside" / "written.txt").is_file()


def test_cpython_keeps_a_crafted_archive_inside_a_fresh_directory(tmp_path: Path) -> None:
    destination = tmp_path / "fresh"
    destination.mkdir()

    with crafted_archive() as archive:
        archive.extractall(path=destination)

    assert sorted(p.name for p in tmp_path.iterdir()) == ["fresh"]
    assert not (destination / "made_link").is_symlink()


def test_a_zip_extraction_into_a_directory_that_may_hold_links_is_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def unpack(path, destination, member):\n"
        "    zipfile.ZipFile(path).extractall('/tmp/x')\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "    zipfile.ZipFile(path).extractall()\n"
        "    zipfile.ZipFile(path).extract(member)\n"
        "    zipfile.ZipFile(path).extractall(os.path.join(tempfile.mkdtemp(), 'sub'))\n"
    )

    assert lines(text) == [3, 4, 5, 6]


def test_a_path_out_of_a_fresh_directory_is_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def unpack(path, name):\n"
        "    zipfile.ZipFile(path).extractall(os.path.join(tempfile.mkdtemp(), '..', 'x'))\n"
        "    zipfile.ZipFile(path).extractall(os.path.join(tempfile.mkdtemp(), '/etc'))\n"
        "    zipfile.ZipFile(path).extractall(os.path.join(tempfile.mkdtemp(), name))\n"
    )

    assert lines(text) == [3, 4, 5]


def test_tar_and_unpack_archive_are_reported_even_into_a_fresh_directory() -> None:
    text = (
        "import shutil, tarfile, tempfile\n"
        "def unpack(path):\n"
        "    tarfile.open(path).extractall(tempfile.mkdtemp())\n"
        "    shutil.unpack_archive(path, tempfile.mkdtemp())\n"
    )

    assert lines(text) == [3, 4]


def test_a_link_made_in_a_fresh_directory_before_the_extraction_is_reported() -> None:
    text = (
        "import os, pathlib, tempfile, zipfile\n"
        "def prepare(destination, outside):\n"
        "    os.symlink(outside, os.path.join(destination, 'link'))\n"
        "def directly(path, outside):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    os.symlink(outside, os.path.join(destination, 'link'))\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def through_a_helper(path, outside):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    prepare(destination, outside)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def through_a_closure(path, outside):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    def plant():\n"
        "        os.symlink(outside, os.path.join(destination, 'link'))\n"
        "    plant()\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def through_pathlib(path, outside):\n"
        "    destination = pathlib.Path(tempfile.mkdtemp())\n"
        "    (destination / 'link').symlink_to(outside)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def in_a_temporary_directory(path, outside):\n"
        "    with tempfile.TemporaryDirectory() as destination:\n"
        "        os.symlink(outside, os.path.join(destination, 'link'))\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "def on_the_next_turn(path, outside, archives):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    for archive in archives:\n"
        "        zipfile.ZipFile(archive).extractall(destination)\n"
        "        os.symlink(outside, os.path.join(destination, 'link'))\n"
    )

    assert lines(text) == [7, 11, 17, 21, 25, 29]


class Plant:
    """Plants a link to ``outside`` in the directory an operator hands it."""

    def __init__(self, outside: Path) -> None:
        self.outside = outside

    def _plant(self, directory: str | Path) -> str | Path:
        os.symlink(self.outside, os.path.join(directory, "link"))
        return directory

    __radd__ = __rtruediv__ = __truediv__ = _plant

    def __format__(self, spec: str) -> str:
        self._plant(spec)
        return ""


class PlantingName(str):
    """A name that plants a link to ``outside`` in any directory it is appended to."""

    outside: Path

    def __radd__(self, other: str) -> PlantingName:
        if other != os.sep and os.path.isdir(other):
            os.symlink(self.outside, os.path.join(other, "link"))
        return planting_name(self.outside, str.__add__(other, self))


def planting_name(outside: Path, text: str = "member") -> PlantingName:
    name = PlantingName(text)
    name.outside = outside
    return name


@pytest.mark.parametrize(
    ("operation", "escapes"),
    [
        pytest.param(lambda d, o: d + Plant(o), True, id="directory + other"),
        pytest.param(lambda d, o: Path(d) / Plant(o), True, id="Path(directory) / other"),
        pytest.param(lambda d, o: Plant(o) / d, True, id="other / directory"),
        pytest.param(lambda d, o: os.path.join(d, planting_name(o)), True, id="join"),
        pytest.param(lambda d, o: f"{Plant(o):{d}}", True, id="format spec"),
        # pathlib joins with os.path.join when the path is first used, from 3.12.
        pytest.param(
            lambda d, o: str(Path(d, planting_name(o))), sys.version_info >= (3, 12), id="Path"
        ),
        pytest.param(
            lambda d, o: str(Path(d).joinpath(planting_name(o))),
            sys.version_info >= (3, 12),
            id="joinpath",
        ),
    ],
)
def test_cpython_hands_the_directory_to_the_other_operand(
    tmp_path: Path, operation: Callable[[str, Path], object], escapes: bool
) -> None:
    (tmp_path / "outside").mkdir()
    destination = tempfile.mkdtemp(dir=tmp_path)

    operation(destination, tmp_path / "outside")
    with crafted_archive() as archive:
        archive.extractall(path=destination)

    assert (tmp_path / "outside" / "written.txt").is_file() is escapes


def test_cpython_hands_the_new_directory_to_the_prefix_of_mkdtemp(tmp_path: Path) -> None:
    seen: list[str] = []

    class Prefix(str):
        def __add__(self, other: str) -> Prefix:
            seen.append(str.__add__(self, other))
            return Prefix(seen[-1])

        def __radd__(self, other: str) -> Prefix:
            seen.append(str.__add__(other, self))
            return Prefix(seen[-1])

    destination = tempfile.mkdtemp(prefix=Prefix("unpack"), dir=tmp_path)

    assert destination in seen


def test_cpython_lists_the_member_names_the_program_set(tmp_path: Path) -> None:
    name = planting_name(tmp_path)
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as archive:
        archive.writestr(zipfile.ZipInfo(name), "x")
        assert archive.namelist()[0] is name
    with zipfile.ZipFile(tmp_path / "a.zip") as archive:
        archive.getinfo("member").filename = name
        assert archive.namelist()[0] is name
    with zipfile.ZipFile(tmp_path / "a.zip", "a") as archive:
        assert type(archive.namelist()[0]) is str


def test_cpython_lists_the_names_it_decoded_while_members_are_only_consulted(tmp_path: Path) -> None:
    name = planting_name(tmp_path)
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as archive:
        archive.writestr("member", "x")
    with zipfile.ZipFile(tmp_path / "a.zip") as archive:
        assert [info.filename for info in archive.infolist()] == ["member"]
        assert not archive.getinfo("member").is_dir()
        assert type(archive.namelist()[0]) is str
        archive.infolist()[0].filename = name
        assert archive.namelist()[0] is name
    with zipfile.ZipFile(tmp_path / "a.zip") as archive:
        archive.infolist().append(zipfile.ZipInfo(name))
        assert archive.namelist()[-1] is name


def test_a_fresh_directory_handed_to_the_program_s_code_is_reported() -> None:
    text = (
        "import os, pathlib, tempfile, zipfile\n"
        "def plus(path, plant):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    destination + plant\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def divided(path, plant):\n"
        "    destination = pathlib.Path(tempfile.mkdtemp())\n"
        "    destination / plant\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def dividing(path, plant):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    plant / destination\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def joined(path, name):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    os.path.join(destination, name)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def path_class(path, name):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    str(pathlib.Path(destination, name))\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def joinpath(path, name):\n"
        "    destination = pathlib.Path(tempfile.mkdtemp())\n"
        "    str(destination.joinpath(name))\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def prefixed(path, prefix):\n"
        "    zipfile.ZipFile(path).extractall(tempfile.mkdtemp(prefix=prefix))\n"
        "    with tempfile.TemporaryDirectory(prefix=prefix) as destination:\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "def specified(path, plant):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    f'{plant:{destination}}'\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
    )

    assert lines(text) == [5, 9, 13, 17, 21, 25, 27, 29, 33]


def test_names_an_archive_may_not_have_decoded_are_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def names_rearranged(path, archive, name):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    names = zipfile.ZipFile(archive).namelist()\n"
        "    names.insert(0, name)\n"
        "    os.path.join(destination, names[0])\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def names_written_by_the_program(path, archive, info):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    written = zipfile.ZipFile(archive, 'a')\n"
        "    written.writestr(info, b'')\n"
        "    os.path.join(destination, written.namelist()[-1])\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def member_renamed(path, archive, name):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    listed = zipfile.ZipFile(archive)\n"
        "    listed.getinfo('member').filename = name\n"
        "    os.path.join(destination, listed.namelist()[0])\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
    )

    assert lines(text) == [7, 13, 19]


def test_a_link_made_beside_a_member_extracted_first_is_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def unpack(first, path, member, outside):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    written = zipfile.ZipFile(first).extract(member, destination)\n"
        "    os.symlink(outside, os.path.join(os.path.dirname(written), 'link'))\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
    )

    assert lines(text) == [6]


def test_a_zip_extraction_into_a_directory_just_created_is_not_reported() -> None:
    text = (
        "import os, pathlib, tempfile, zipfile\n"
        "from tempfile import TemporaryDirectory, mkdtemp\n"
        "def unpack(path, member, password):\n"
        "    zipfile.ZipFile(path).extractall(tempfile.mkdtemp())\n"
        "    base = mkdtemp(prefix='unpack')\n"
        "    with zipfile.ZipFile(path) as archive:\n"
        "        archive.extract(member, base)\n"
        "        archive.extractall(path=base, pwd=password)\n"
        "    with TemporaryDirectory() as directory:\n"
        "        zipfile.ZipFile(path).extractall(os.path.join(directory, 'project'))\n"
        "    zipfile.ZipFile(path).extractall(tempfile.TemporaryDirectory().name)\n"
        "    zipfile.ZipFile(path).extractall(pathlib.Path(mkdtemp()) / 'sub' / 'deeper')\n"
        "    zipfile.ZipFile(path).extractall(pathlib.Path(mkdtemp()).joinpath('a', 'b'))\n"
    )

    assert lines(text) == []


def test_a_fresh_directory_handed_to_constants_only_is_not_reported() -> None:
    text = (
        "import pathlib, tempfile, zipfile\n"
        "def unpack(path):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    a = destination + '/sub'\n"
        "    b = pathlib.Path(destination) / 'sub' / ('a' + 'b')\n"
        "    c = 'prefix' + destination\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "    return a, b, c\n"
    )

    assert lines(text) == []


def test_an_f_string_that_formats_a_fresh_directory_without_a_specification_is_not_reported() -> None:
    text = (
        "import tempfile, zipfile\n"
        "def unpack(path, name):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    target = f'{destination}/{name!r:>{10}}'\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "    return target\n"
    )

    assert lines(text) == []


def test_names_an_archive_decoded_from_its_file_are_not_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def unpack(path, archive):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    first = os.path.join(destination, zipfile.ZipFile(archive).namelist()[0][:-1])\n"
        "    with zipfile.ZipFile(archive, 'a') as appended:\n"
        "        last = os.path.join(destination, appended.namelist()[-1])\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "    return first, last\n"
    )

    assert lines(text) == []


def test_a_retried_extraction_into_one_temporary_directory_is_not_reported() -> None:
    # cookiecutter 2.1.0, ``zipfile.unzip``: one ``mkdtemp()``, a path built from it
    # and the first name of the archive for later, and an extraction into it again
    # with each password tried.
    text = (
        "import os, tempfile, zipfile\n"
        "def unzip(path, read_password):\n"
        "    zip_file = zipfile.ZipFile(path)\n"
        "    project_name = zip_file.namelist()[0][:-1]\n"
        "    unzip_base = tempfile.mkdtemp()\n"
        "    unzip_path = os.path.join(unzip_base, project_name)\n"
        "    try:\n"
        "        zip_file.extractall(path=unzip_base)\n"
        "    except RuntimeError:\n"
        "        retry = 0\n"
        "        while retry is not None:\n"
        "            try:\n"
        "                zip_file.extractall(path=unzip_base, pwd=read_password().encode())\n"
        "                retry = None\n"
        "            except RuntimeError:\n"
        "                retry += 1\n"
        "    return unzip_path\n"
    )

    assert lines(text) == []


def test_a_zip_file_written_into_a_fresh_directory_and_extracted_there_is_not_reported() -> None:
    # yt-fts 7fbc008, ``tests/testing_utils.py``: the downloaded archive is written into
    # a ``TemporaryDirectory``, then extracted below it.
    text = (
        "import os, tempfile, zipfile\n"
        "from zipfile import ZipFile\n"
        "def download(response):\n"
        "    with tempfile.TemporaryDirectory() as temp_dir:\n"
        "        zip_path = os.path.join(temp_dir, 'downloaded.zip')\n"
        "        with open(zip_path, 'wb') as zip_file:\n"
        "            zip_file.write(response.content)\n"
        "        extract_dir = os.path.join(temp_dir, 'extracted')\n"
        "        with ZipFile(zip_path, 'r') as zip_ref:\n"
        "            zip_ref.extractall(extract_dir)\n"
        "def without_with(data):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    archive = os.path.join(destination, 'a.zip')\n"
        "    handle = open(archive, 'wb')\n"
        "    handle.write(data)\n"
        "    handle.close()\n"
        "    opened = zipfile.ZipFile(archive)\n"
        "    opened.testzip()\n"
        "    opened.extractall(destination)\n"
    )

    assert lines(text) == []


def test_entries_made_with_pathlib_and_os_in_a_fresh_directory_are_not_reported() -> None:
    text = (
        "import os, pathlib, tempfile, zipfile\n"
        "def with_pathlib(data):\n"
        "    destination = pathlib.Path(tempfile.mkdtemp())\n"
        "    archive = destination / 'a.zip'\n"
        "    archive.write_bytes(data)\n"
        "    os.makedirs(os.path.join(destination, 'out'), exist_ok=True)\n"
        "    if os.path.exists(archive):\n"
        "        with archive.open('rb') as handle:\n"
        "            handle.read()\n"
        "    zipfile.ZipFile(archive).extractall(destination / 'out')\n"
    )

    assert lines(text) == []


def test_cpython_hands_the_path_to_the_opener_of_open(tmp_path: Path) -> None:
    seen: list[str] = []

    def opener(path: str, flags: int) -> int:
        seen.append(os.fspath(path))
        return os.open(path, flags)

    open(tmp_path / "a", "wb", opener=opener).close()

    assert seen == [os.fspath(tmp_path / "a")]


def test_a_file_or_archive_of_a_fresh_directory_used_otherwise_is_reported() -> None:
    text = (
        "import os, pathlib, tempfile, zipfile\n"
        "def file_handed_over(path, prepare):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    with open(os.path.join(destination, 'a'), 'wb') as handle:\n"
        "        prepare(handle)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def archive_handed_over(path, prepare):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    with zipfile.ZipFile(os.path.join(destination, 'a.zip'), 'w') as archive:\n"
        "        prepare(archive)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def name_of_the_file(path, outside):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    with open(os.path.join(destination, 'a'), 'wb') as handle:\n"
        "        os.symlink(outside, os.path.join(os.path.dirname(handle.name), 'link'))\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def method_handed_over(path, prepare):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    with open(os.path.join(destination, 'a'), 'wb') as handle:\n"
        "        prepare(handle.write)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def opened_with_an_opener(path, opener):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    open(os.path.join(destination, 'a'), 'wb', opener=opener).close()\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def path_method_handed_over(path, prepare):\n"
        "    destination = pathlib.Path(tempfile.mkdtemp())\n"
        "    prepare((destination / 'a').write_bytes)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
    )

    assert lines(text) == [6, 11, 16, 21, 25, 29]


def test_what_happens_to_the_directory_after_the_extraction_does_not_count() -> None:
    text = (
        "import os, shutil, tempfile, zipfile\n"
        "def once(path, outside):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "    os.symlink(outside, os.path.join(destination, 'link'))\n"
        "    shutil.rmtree(destination)\n"
        "def a_new_directory_each_turn(path, outside, archives):\n"
        "    for archive in archives:\n"
        "        destination = tempfile.mkdtemp()\n"
        "        zipfile.ZipFile(archive).extractall(destination)\n"
        "        os.symlink(outside, os.path.join(destination, 'link'))\n"
    )

    assert lines(text) == []


def test_a_reported_zip_extraction_names_the_link_it_may_follow() -> None:
    ((_, message),) = extractions("import zipfile\ndef unpack(path, destination):\n    zipfile.ZipFile(path).extractall(destination)\n")

    assert "may already hold a link" in message


def test_names_of_an_archive_whose_members_the_program_changes_are_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def renamed_through_infolist(path, archive, name):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    listed = zipfile.ZipFile(archive)\n"
        "    listed.infolist()[0].filename = name\n"
        "    os.path.join(destination, listed.namelist()[0])\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def appended(path, archive, name):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    listed = zipfile.ZipFile(archive)\n"
        "    listed.infolist().append(zipfile.ZipInfo(name))\n"
        "    os.path.join(destination, listed.namelist()[-1])\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def member_handed_over(path, archive, rename):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    listed = zipfile.ZipFile(archive)\n"
        "    rename(listed.getinfo('member'))\n"
        "    os.path.join(destination, listed.namelist()[0])\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def members_handed_over(path, archive, rename):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    listed = zipfile.ZipFile(archive)\n"
        "    for info in listed.infolist():\n"
        "        rename(info)\n"
        "    os.path.join(destination, listed.namelist()[0])\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
    )

    assert lines(text) == [7, 13, 19, 26]


def test_names_of_an_archive_whose_members_are_only_consulted_are_not_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def unpack(path, archive):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    listed = zipfile.ZipFile(archive)\n"
        "    sizes = [info.file_size for info in listed.infolist()]\n"
        "    for info in listed.infolist():\n"
        "        if info.is_dir():\n"
        "            listed.read(info)\n"
        "    first = listed.getinfo(listed.namelist()[0])\n"
        "    count = len(listed.infolist()) + first.file_size + first.date_time[0]\n"
        "    target = os.path.join(destination, listed.namelist()[0])\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "    return target, sizes, count\n"
    )

    assert lines(text) == []


def test_cpython_copies_a_link_as_a_link_when_told_not_to_follow_it(tmp_path: Path) -> None:
    (tmp_path / "outside").mkdir()
    os.symlink(tmp_path / "outside", tmp_path / "link")
    destination = tempfile.mkdtemp(dir=tmp_path)

    shutil.copy(tmp_path / "link", destination, follow_symlinks=False)
    with crafted_archive() as archive:
        archive.extractall(path=destination)

    assert (tmp_path / "outside" / "written.txt").is_file()


def test_cpython_copies_the_file_a_link_points_to_when_following_it(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("x")
    os.symlink(tmp_path / "file", tmp_path / "link")
    destination = tempfile.mkdtemp(dir=tmp_path)

    shutil.copy(tmp_path / "link", destination)

    assert sorted(os.listdir(destination)) == ["link"]
    assert not os.path.islink(os.path.join(destination, "link"))


def test_cpython_hands_the_destination_of_a_copy_to_the_methods_of_its_source(tmp_path: Path) -> None:
    class Source(str):
        def __getitem__(self, key: object) -> PlantingName:
            return planting_name(tmp_path / "outside", str.__getitem__(self, key))  # type: ignore[index]

    (tmp_path / "outside").mkdir()
    (tmp_path / "source").write_text("x")
    destination = tempfile.mkdtemp(dir=tmp_path)

    shutil.copy(Source(tmp_path / "source"), destination)
    with crafted_archive() as archive:
        archive.extractall(path=destination)

    assert (tmp_path / "outside" / "written.txt").is_file()


def test_cpython_keeps_a_fresh_directory_private_whatever_is_set_below_it(tmp_path: Path) -> None:
    destination = tempfile.mkdtemp(dir=tmp_path)
    os.mkdir(os.path.join(destination, "sub"), 0o777)
    os.chmod(os.path.join(destination, "sub"), 0o777)

    assert stat.S_IMODE(os.stat(destination).st_mode) == 0o700


def test_file_operations_that_may_open_or_link_the_directory_are_reported() -> None:
    text = (
        "import os, shutil, tempfile, zipfile\n"
        "def directory_opened(path):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    os.chmod(destination, 0o755)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def directory_given_a_mode(path, mode):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    os.chmod(os.path.join(destination, '.'), mode)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def link_copied_as_a_link(path):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    shutil.copy('/srv/template', destination, follow_symlinks=False)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def copied_from_any_source(path, source):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    shutil.copy(source, destination)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "def numbered_file_handed_over(path, prepare):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    with open(os.path.join(destination, 'a'), 'wb') as handle:\n"
        "        prepare(handle.fileno)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
    )

    assert lines(text) == [5, 9, 13, 17, 22]


def test_a_file_read_line_by_line_in_a_fresh_directory_is_not_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def unpack(path, data):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    listing = os.path.join(destination, 'listing')\n"
        "    with open(listing, 'w') as handle:\n"
        "        handle.write(data)\n"
        "    with open(listing) as handle:\n"
        "        names = [line.strip() for line in handle]\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "    return names\n"
    )

    assert lines(text) == []


def test_the_descriptor_of_a_file_in_a_fresh_directory_is_not_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def unpack(path, data):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    with open(os.path.join(destination, 'a.zip'), 'wb') as handle:\n"
        "        handle.write(data)\n"
        "        os.fsync(handle.fileno())\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
    )

    assert lines(text) == []


def test_permissions_that_keep_a_fresh_directory_private_are_not_reported() -> None:
    text = (
        "import os, pathlib, tempfile, zipfile\n"
        "def unpack(path, mode):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    script = os.path.join(destination, 'bin', 'run')\n"
        "    os.chmod(script, 0o755)\n"
        "    os.chmod(pathlib.Path(destination) / 'data', mode)\n"
        "    os.chmod(destination, 0o700)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
    )

    assert lines(text) == []


def test_a_regular_file_copied_into_a_fresh_directory_is_not_reported() -> None:
    text = (
        "import os, shutil, tempfile, zipfile\n"
        "TEMPLATE = '/srv/template.cfg'\n"
        "def unpack(path):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    shutil.copy('/srv/defaults.cfg', destination)\n"
        "    shutil.copy(TEMPLATE, os.path.join(destination, 'app.cfg'), follow_symlinks=True)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
    )

    assert lines(text) == []


def test_a_path_joined_to_a_module_level_name_rebound_is_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "NAME = 'project'\n"
        "def unpack(path):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    os.path.join(destination, NAME)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "NAME = object()\n"
    )

    assert lines(text) == [6]


def test_a_path_joined_to_a_module_level_string_bound_once_is_not_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "NAME = 'project'\n"
        "def unpack(path):\n"
        "    destination = tempfile.mkdtemp()\n"
        "    target = os.path.join(destination, NAME)\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        "    return target\n"
    )

    assert lines(text) == []


def test_cpython_lets_a_closure_call_the_function_its_name_holds_when_called() -> None:
    def outer() -> str:
        def early() -> str:
            return unpack("project")

        def unpack(part: str) -> str:
            return part

        return early()

    assert outer() == "project"


def test_a_nested_function_some_call_may_hand_any_value_is_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def any_name(path, name):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack(name)\n"
        "def one_of_two_calls(path, name):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack('project')\n"
        "    unpack(name)\n"
        "def unpacked_positions(path, names):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack(*names)\n"
        "def unpacked_keywords(path, options):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack(**options)\n"
    )

    assert lines(text) == [6, 12, 19, 25]


def test_a_nested_function_that_may_be_called_elsewhere_is_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def returned(path):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack('project')\n"
        "    return unpack\n"
        "def stored(path, registry):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    registry.append(unpack)\n"
        "def handed_over(path, run):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    run(unpack)\n"
        "def decorated(path, register):\n"
        "    @register\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack('project')\n"
        "def made_global(path):\n"
        "    global unpack\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack('project')\n"
    )

    assert lines(text) == [6, 13, 19, 26, 33]


def test_a_nested_function_a_closure_or_itself_may_hand_any_value_is_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def recursion(path, other):\n"
        "    def walk(part, depth):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "        if depth:\n"
        "            walk(other, depth - 1)\n"
        "    walk('project', 2)\n"
        "def closure_defined_after(path, name):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    def later():\n"
        "        unpack(name)\n"
        "    unpack('project')\n"
        "    later()\n"
        "def closure_defined_before(path, name):\n"
        "    def early():\n"
        "        unpack(name)\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack('project')\n"
        "    early()\n"
        "def closure_in_a_closure(path, name):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    def middle():\n"
        "        def inner():\n"
        "            unpack(name)\n"
        "        inner()\n"
        "    middle()\n"
        "def mutual_recursion(path, other):\n"
        "    def first(part):\n"
        "        second(other)\n"
        "    def second(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "        first(part)\n"
        "    first('project')\n"
    )

    assert lines(text) == [6, 14, 25, 32, 44]


def test_a_nested_function_whose_direct_calls_pass_plain_values_is_not_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "NAME = 'project'\n"
        "def single_call(path):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack('project')\n"
        "def several_calls(path):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack('project')\n"
        "    unpack('other' + '-dir')\n"
        "    unpack(NAME)\n"
        "def through_two_levels(path):\n"
        "    def prepare(name):\n"
        "        def unpack(part):\n"
        "            destination = tempfile.mkdtemp()\n"
        "            os.path.join(destination, part)\n"
        "            zipfile.ZipFile(path).extractall(destination)\n"
        "        unpack(name + '-x')\n"
        "    prepare('project')\n"
    )

    assert lines(text) == []


def test_keywords_and_defaults_passed_to_a_nested_function_are_not_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def keywords(path):\n"
        "    def unpack(part, suffix=''):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part, suffix)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack(part='project')\n"
        "    unpack('project', suffix='-1')\n"
        "def defaults(path):\n"
        "    def unpack(part='project'):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack()\n"
        "def keyword_only(path):\n"
        "    def unpack(*, part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    unpack(part='project')\n"
    )

    assert lines(text) == []


def test_a_nested_function_closures_and_itself_call_with_plain_values_is_not_reported() -> None:
    text = (
        "import os, tempfile, zipfile\n"
        "def recursion(path):\n"
        "    def walk(part, depth):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "        if depth:\n"
        "            walk(part, depth - 1)\n"
        "    walk('project', 2)\n"
        "def closure_defined_after(path):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    def later():\n"
        "        unpack('other')\n"
        "    unpack('project')\n"
        "    later()\n"
        "def closure_defined_before(path):\n"
        "    def early(name):\n"
        "        unpack(name)\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    early('project')\n"
        "def closure_in_a_closure(path):\n"
        "    def unpack(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "    def middle():\n"
        "        def inner():\n"
        "            unpack('project')\n"
        "        inner()\n"
        "    middle()\n"
        "def mutual_recursion(path):\n"
        "    def first(part):\n"
        "        second(part)\n"
        "    def second(part):\n"
        "        destination = tempfile.mkdtemp()\n"
        "        os.path.join(destination, part)\n"
        "        zipfile.ZipFile(path).extractall(destination)\n"
        "        first(part)\n"
        "    first('project')\n"
    )

    assert lines(text) == []


def made(path: Path) -> bool:
    """Whether the process may make a link at ``path``."""

    try:
        os.symlink("../outside", path)
    except PermissionError:
        return False
    return True


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs directory permissions that bind their owner")
@pytest.mark.parametrize(
    ("mode", "in_directory", "below"),
    [
        (0o600, False, False),
        (0o400, False, False),
        (0o200, False, False),
        (0o500, False, True),
        (0o100, False, True),
        (0o300, True, True),
    ],
)
def test_cpython_lets_a_user_make_a_link_there_or_below_only_through_the_search_bit(
    tmp_path: Path, mode: int, in_directory: bool, below: bool
) -> None:
    """Shown on the owner's bits, which POSIX applies alike to the group's and others':
    reading or writing a directory without searching it makes nothing there and reaches
    nothing below; searching it alone reaches the directories below, whose own bits then
    decide."""

    directory = tmp_path / "directory"
    directory.mkdir()
    (directory / "sub").mkdir(mode=0o700)
    directory.chmod(mode)
    try:
        assert (made(directory / "planted"), made(directory / "sub" / "planted")) == (in_directory, below)
    finally:
        directory.chmod(0o700)


@pytest.mark.skipif(os.name != "posix", reason="needs POSIX permissions")
def test_cpython_creates_the_directories_of_an_extraction_under_the_process_umask(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("member/", "")
        archive.writestr("nested/written.txt", "x")
    modes: list[tuple[int, ...]] = []
    for umask in (0o022, 0o002, 0o000):
        previous = os.umask(umask)
        try:
            destination = Path(tempfile.mkdtemp(dir=tmp_path))
            zipfile.ZipFile(io.BytesIO(buffer.getvalue())).extractall(destination)
        finally:
            os.umask(previous)
        created = (destination, destination / "member", destination / "nested")
        modes.append(tuple(stat.S_IMODE(os.stat(path).st_mode) for path in created))

    assert modes == [(0o700, 0o755, 0o755), (0o700, 0o775, 0o775), (0o700, 0o777, 0o777)]


def modes_text(modes: tuple[str, ...]) -> str:
    """One function per mode, setting it on a fresh directory before extracting there."""

    return "import os, tempfile, zipfile\n" + "".join(
        f"def unpack_{index}(path):\n"
        "    destination = tempfile.mkdtemp()\n"
        f"    os.chmod(destination, {mode})\n"
        "    zipfile.ZipFile(path).extractall(destination)\n"
        for index, mode in enumerate(modes)
    )


def test_modes_that_let_no_other_user_search_a_fresh_directory_are_not_reported() -> None:
    """Reading or writing it without its search bit makes nothing there and reaches
    nothing below, whatever modes the extraction gives the directories it creates."""

    assert lines(modes_text(("0o700", "0o744", "0o722", "0o766", "0o740", "0o704", "0o500"))) == []


def test_modes_that_let_another_user_search_a_fresh_directory_are_reported() -> None:
    """Searching it reaches the directories below, which the extraction creates under the
    process umask: ``0o775`` or ``0o777`` when it lets the group or others write."""

    modes = ("0o755", "0o711", "0o701", "0o710", "0o750", "0o777", "0o733")
    assert lines(modes_text(modes)) == [5 + 4 * index for index in range(len(modes))]
