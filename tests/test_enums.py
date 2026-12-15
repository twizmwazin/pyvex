import copy
import pickle

import pyvex
from pyvex.enums import (
    STR_ENUMS,
    IREffect,
    IRLoadGOp,
    IRMBusEvent,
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


def test_loadg_dirty_mbe_coerced():
    a = pyvex.expr.RdTmp.get_instance(1)
    loadg = pyvex.stmt.LoadG("Iend_LE", "ILGop_16Sto32", 3, a, a, a)
    assert loadg.cvt is IRLoadGOp.ILGop_16Sto32
    assert loadg.cvt_types == ("Ity_I16", "Ity_I32")
    assert pyvex.stmt.LoadG("Iend_LE", IRLoadGOp.ILGop_Ident64, 3, a, a, a) == pyvex.stmt.LoadG(
        "Iend_LE", "ILGop_Ident64", 3, a, a, a
    )
    assert pyvex.stmt.MBE("Imbe_Fence").event is IRMBusEvent.Imbe_Fence
    assert str(pyvex.stmt.MBE("Imbe_Fence")) == "MBusEvent-Imbe_Fence"
    assert pyvex.stmt.Dirty("f", a, (), 0, "Ifx_Read", a, 1, 0).mFx is IREffect.Ifx_Read
    assert pyvex.stmt.Dirty("f", a, (), 0, None, None, None, None).mFx is None


def test_loadg_dirty_lifted():
    # ARM: ldrne r0, [r1]; bx lr -- a guarded load
    irsb = pyvex.lift(bytes.fromhex("000091151eff2fe1"), 0x1000, pyvex.ARCH_ARM_LE)
    loads = [stmt for stmt in irsb.statements if isinstance(stmt, pyvex.stmt.LoadG)]
    assert loads
    assert all(stmt.cvt is IRLoadGOp.ILGop_Ident32 for stmt in loads)
    assert irsb.typecheck()
    # amd64: cpuid -- a dirty call
    irsb = pyvex.lift(bytes.fromhex("0fa2"), 0x1000, pyvex.ARCH_AMD64)
    dirties = [stmt for stmt in irsb.statements if isinstance(stmt, pyvex.stmt.Dirty)]
    assert dirties
    assert all(type(stmt.mFx) is IREffect for stmt in dirties)
