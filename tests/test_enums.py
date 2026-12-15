import copy
import pickle

import pyvex
from pyvex.enums import (
    STR_ENUMS,
    IREndness,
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


def test_irendness_lifted():
    seen = set()
    for stmt in lifted().statements:
        if isinstance(stmt, pyvex.stmt.Store):
            assert stmt.end is IREndness.Iend_LE
            seen.add(type(stmt))
        for expr in stmt.expressions:
            if isinstance(expr, pyvex.expr.Load):
                assert expr.end is IREndness.Iend_LE
                seen.add(type(expr))
    assert seen == {pyvex.stmt.Store, pyvex.expr.Load}


def test_irendness_coerced():
    a = pyvex.expr.RdTmp.get_instance(1)
    assert pyvex.stmt.Store(a, a, "Iend_BE").end is IREndness.Iend_BE
    assert pyvex.stmt.LLSC(a, a, 1, "Iend_BE").end is IREndness.Iend_BE
    assert pyvex.stmt.StoreG("Iend_LE", a, a, a).end is IREndness.Iend_LE
    assert pyvex.stmt.LoadG("Iend_LE", "ILGop_16Sto32", 3, a, a, a).end is IREndness.Iend_LE
    assert pyvex.stmt.CAS(a, a, None, a, None, 1, 0xFFFFFFFF, "Iend_LE").end is IREndness.Iend_LE
    assert pyvex.expr.Load("Iend_LE", "Ity_I8", a).end is IREndness.Iend_LE


def test_irendness_hash_and_equality():
    a = pyvex.expr.RdTmp.get_instance(1)
    from_str = pyvex.stmt.Store(a, a, "Iend_LE")
    from_enum = pyvex.stmt.Store(a, a, IREndness.Iend_LE)
    # an attribute assigned after construction is not coerced
    assigned = pyvex.stmt.Store(a, a, IREndness.Iend_BE)
    assigned.end = "Iend_LE"
    assert type(assigned.end) is str

    assert from_str == from_enum == assigned
    assert hash(from_str) == hash(from_enum) == hash(assigned)


def test_irendness_arches():
    assert pyvex.ARCH_AMD64.memory_endness is IREndness.Iend_LE
    assert pyvex.ARCH_AMD64.instruction_endness is IREndness.Iend_BE
    assert pyvex.ARCH_PPC32.memory_endness is IREndness.Iend_BE
    assert pyvex.ARCH_ARM_BE_LE.memory_endness is IREndness.Iend_BE
    assert pyvex.ARCH_ARM_BE_LE.instruction_endness is IREndness.Iend_LE
    assert pyvex.ARCH_PPC32.vex_archinfo["endness"] == pvc.VexEndnessBE
    assert pyvex.ARCH_AMD64.vex_archinfo["endness"] == pvc.VexEndnessLE
