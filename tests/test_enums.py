import copy
import pickle

import pyvex
from pyvex.enums import (
    STR_ENUMS,
    IROp,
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


def test_irop_lifted():
    ops = lifted().operations
    assert ops
    assert all(type(op) is IROp for op in ops)


def test_irop_coerced():
    a = pyvex.expr.RdTmp.get_instance(1)
    assert pyvex.expr.Unop("Iop_Not8", [a]).op is IROp.Iop_Not8
    assert pyvex.expr.Binop("Iop_Add8", [a, a]).op is IROp.Iop_Add8
    assert pyvex.expr.Binop(None, [a, a], op_int=pvc.Iop_Add8).op is IROp.Iop_Add8
    assert pyvex.expr.Triop("Iop_AddF64", [a, a, a]).op is IROp.Iop_AddF64
    assert pyvex.expr.Qop("Iop_MAddF64", [a, a, a, a]).op is IROp.Iop_MAddF64
    assert pyvex.expr.Unop("Iop_Not8", [a]) == pyvex.expr.Unop(IROp.Iop_Not8, [a])
    assert hash(pyvex.expr.Unop("Iop_Not8", [a])) == hash(pyvex.expr.Unop(IROp.Iop_Not8, [a]))

    # ops that only exist in pyvex stay strings, and still have a signature
    mod = pyvex.expr.Binop("Iop_Mod32", [a, a])
    assert type(mod.op) is str
    assert pyvex.expr.op_arg_types(mod.op) == ("Ity_I32", ("Ity_I32", "Ity_I32"))
    assert pyvex.expr.get_op_retty(IROp.Iop_Add64) == "Ity_I64"
