import copy
import pickle

import pyvex
from pyvex.enums import (
    STR_ENUMS,
    IRType,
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


def test_irtype_lifted():
    irsb = lifted()
    assert all(type(ty) is IRType for ty in irsb.tyenv.types)
    assert irsb.tyenv.wordty is IRType.Ity_I64
    for stmt in irsb.statements:
        for expr in stmt.expressions:
            assert type(expr.result_type(irsb.tyenv)) is IRType
            if isinstance(expr, (pyvex.expr.Load, pyvex.expr.Get)):
                assert type(expr.ty) is IRType
            if isinstance(expr, pyvex.expr.Const):
                assert type(expr.con.type) is IRType


def test_irtype_coerced():
    a = pyvex.expr.RdTmp.get_instance(1)
    assert pyvex.expr.Get(0, "Ity_I16").ty is IRType.Ity_I16
    assert pyvex.expr.Load("Iend_LE", "Ity_I8", a).ty is IRType.Ity_I8
    assert pyvex.expr.CCall("Ity_I32", None, ()).retty is IRType.Ity_I32
    assert pyvex.IRRegArray(0, "Ity_F64", 8).elemTy is IRType.Ity_F64
    loadg = pyvex.stmt.LoadG("Iend_LE", "ILGop_16Sto32", 3, a, a, a)
    assert loadg.cvt_types == ("Ity_I16", "Ity_I32")
    assert all(type(ty) is IRType for ty in loadg.cvt_types)
    # an op that libVEX doesn't have still gets a signature
    assert pyvex.expr.op_arg_types("Iop_Mod32") == (IRType.Ity_I32, (IRType.Ity_I32, IRType.Ity_I32))
    assert all(type(ty) is IRType for ty in pyvex.expr.op_arg_types("Iop_Mod32")[1])

    tyenv = pyvex.IRTypeEnv(pyvex.ARCH_X86)
    tyenv.add("Ity_I32")
    assert type(tyenv.types[0]) is IRType
    assert tyenv.wordty is IRType.Ity_I32


def test_irtype_consts():
    assert pyvex.const.U32.type is IRType.Ity_I32
    assert pyvex.const.vex_int_class(128).type is IRType.Ity_I128
    # no such type in libVEX
    assert type(pyvex.const.vex_int_class(24).type) is str
    assert pyvex.const.vex_int_class(24).type == "Ity_I24"
    assert pyvex.const.ty_to_const_class(IRType.Ity_I64) is pyvex.const.U64
    assert pyvex.const.get_type_size(IRType.Ity_V256) == 256


def test_irtype_gymrat():
    from pyvex.lifting.util import Type

    assert Type.int_32 is IRType.Ity_I32
    assert Type.ieee_float_64 is IRType.Ity_F64
    assert Type.int_24 == "Ity_I24"
