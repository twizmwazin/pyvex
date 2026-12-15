import copy
import pickle

import pyvex
from pyvex.enums import (
    STR_ENUMS,
    IRJumpKind,
    get_enum_from_int,
    get_int_from_enum,
)
from pyvex.native import pvc
from pyvex.utils import stable_hash

SENTINELS = {"Iop_FIRST_EVEX", "Iop_LAST_NOT_EVEX", "Iop_LAST"}
LIFTED = None


def lifted():
    """
    An amd64 block with a store, a load and a conditional exit, extended by a second block.
    """
    global LIFTED  # pylint: disable=global-statement
    if LIFTED is None:
        # push rbp; mov rbp, rsp; jz +0 // mov eax, [rbp-4]; ret
        LIFTED = pyvex.lift(bytes.fromhex("554889e57400"), 0x1000, pyvex.ARCH_AMD64, opt_level=0)
        LIFTED.extend(pyvex.lift(bytes.fromhex("8b45fcc3"), 0x1006, pyvex.ARCH_AMD64, opt_level=0))
        assert LIFTED.typecheck()
    return LIFTED


def test_enums_match_libvex():
    """
    The enums spelled out in Python must have exactly the enumerators of the C enums they mirror.
    """
    assert STR_ENUMS
    for name, enum in STR_ENUMS.items():
        expected = set(pvc.enums[name])
        if name == "IROp":
            expected = (expected | set(pvc.enums["IROp_EVEX"])) - SENTINELS
        assert set(enum.__members__) == expected, name
        for member in enum:
            assert member.name == member.value
            assert member.vex_int == getattr(pvc, member.name)
            assert get_int_from_enum(member) == getattr(pvc, member.name)
            assert get_enum_from_int(member.vex_int, enum) is member
            assert get_enum_from_int(member.vex_int, name) is member


def test_members_are_strings():
    for enum in STR_ENUMS.values():
        for member in enum:
            name = member.name
            assert member == name
            assert hash(member) == hash(name)
            assert str(member) == f"{member}" == "%s" % member == name
            assert {name: 1}[member] == 1
            assert {member: 1}[name] == 1
            assert member[4:] == name[4:] and type(member[4:]) is str
            assert pickle.loads(pickle.dumps(member)) is member
            assert copy.deepcopy(member) is member
            # the hash of a VEXObject must be the stable one of the string, not the per-process hash of the member
            assert stable_hash((member,)) == stable_hash((name,))


def test_coerce():
    for enum in STR_ENUMS.values():
        for member in enum:
            assert enum.coerce(member.value) is member
            assert enum.coerce(member) is member
        # names libVEX doesn't have pass through untouched
        assert type(enum.coerce("Ixx_Nonexistent")) is str
        assert enum.coerce(None) is None


def test_irjumpkind_lifted():
    irsb = lifted()
    assert irsb.jumpkind is IRJumpKind.Ijk_Ret
    exits = [stmt for stmt in irsb.statements if isinstance(stmt, pyvex.stmt.Exit)]
    assert exits
    assert all(stmt.jk is IRJumpKind.Ijk_Boring for stmt in exits)
    assert all(type(jk) is IRJumpKind for jk in irsb.constant_jump_targets_and_jumpkinds.values())
    assert pyvex.lift(b"\x0f\x0b", 0, pyvex.ARCH_AMD64).jumpkind is IRJumpKind.Ijk_NoDecode


def test_irjumpkind_coerced():
    g = pyvex.expr.RdTmp.get_instance(2)
    assert pyvex.stmt.Exit(g, pyvex.const.U32(0), "Ijk_Call", 0).jk is IRJumpKind.Ijk_Call
    assert pyvex.IRSB.empty_block(pyvex.ARCH_X86, 0, jumpkind="Ijk_Boring").jumpkind is IRJumpKind.Ijk_Boring
    irsb = pyvex.IRSB.from_py(pyvex.IRTypeEnv(pyvex.ARCH_X86), [], g, "Ijk_Call", 0, pyvex.ARCH_X86)
    assert irsb.jumpkind is IRJumpKind.Ijk_Call
    # jumpkinds that libVEX doesn't have stay strings
    assert type(pyvex.IRSB.empty_block(pyvex.ARCH_X86, 0, jumpkind="Ijk_FakeRet").jumpkind) is str


def test_irjumpkind_gymrat():
    from pyvex.lifting.util import JumpKind

    assert JumpKind.Boring is IRJumpKind.Ijk_Boring
    assert JumpKind.NoDecode is IRJumpKind.Ijk_NoDecode
