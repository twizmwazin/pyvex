import copy
import pickle

import pyvex
from pyvex.enums import (
    STR_ENUMS,
    DataRefTypes,
    IRConstTag,
    IREffect,
    IREndness,
    IRExprTag,
    IRJumpKind,
    IRLoadGOp,
    IRMBusEvent,
    IROp,
    IRStmtTag,
    IRType,
    VexArch,
    VexEndness,
    VexRegisterUpdates,
    get_enum_from_int,
    get_int_from_enum,
)
from pyvex.native import pvc

SENTINELS = {"Iop_FIRST_EVEX", "Iop_LAST_NOT_EVEX", "Iop_LAST"}


def test_enums_match_libvex():
    """
    The enums spelled out in Python must have exactly the enumerators of the C enums they mirror.
    """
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

    for enum in (VexEndness, VexRegisterUpdates, DataRefTypes):
        assert {m.name: m.value for m in enum} == pvc.enums[enum.__name__]


def test_members_are_strings():
    assert IRType.Ity_I32 == "Ity_I32"
    assert hash(IRType.Ity_I32) == hash("Ity_I32")
    assert str(IRType.Ity_I32) == f"{IRType.Ity_I32}" == "%s" % IRType.Ity_I32 == "Ity_I32"
    assert {"Ijk_Boring": 1}[IRJumpKind.Ijk_Boring] == 1
    assert {IRJumpKind.Ijk_Boring: 1}["Ijk_Boring"] == 1
    assert IROp.Iop_Add32[4:] == "Add32"
    assert pickle.loads(pickle.dumps(IROp.Iop_Add32)) is IROp.Iop_Add32
    assert copy.deepcopy(IRType.Ity_I8) is IRType.Ity_I8


def test_coerce():
    assert IRType.coerce("Ity_I32") is IRType.Ity_I32
    assert IRType.coerce(IRType.Ity_I32) is IRType.Ity_I32
    # names libVEX doesn't have pass through untouched
    assert type(IRType.coerce("Ity_I24")) is str
    assert type(IROp.coerce("Iop_Mod32")) is str
    assert IREffect.coerce(None) is None


def test_lifted_block_uses_enums():
    # push rbp; mov rbp, rsp; jz +0; mov eax, [rbp-4]; ret
    irsb = pyvex.lift(bytes.fromhex("554889e574008b45fcc3"), 0x1000, pyvex.ARCH_AMD64, opt_level=0)
    irsb2 = pyvex.lift(bytes.fromhex("8b45fcc3"), 0x1006, pyvex.ARCH_AMD64, opt_level=0)
    irsb.extend(irsb2)

    assert irsb.jumpkind is IRJumpKind.Ijk_Ret
    assert all(type(ty) is IRType for ty in irsb.tyenv.types)
    assert irsb.tyenv.wordty is IRType.Ity_I64
    assert all(type(op) is IROp for op in irsb.operations)
    seen = set()
    for stmt in irsb.statements:
        assert type(stmt.tag) is IRStmtTag
        seen.add(stmt.tag)
        if isinstance(stmt, pyvex.stmt.Store):
            assert stmt.end is IREndness.Iend_LE
        if isinstance(stmt, pyvex.stmt.Exit):
            assert stmt.jk is IRJumpKind.Ijk_Boring
        for expr in stmt.expressions:
            assert type(expr.tag) is IRExprTag
            assert type(expr.result_type(irsb.tyenv)) is IRType
            if isinstance(expr, pyvex.expr.Load):
                assert expr.end is IREndness.Iend_LE
                assert type(expr.ty) is IRType
            if isinstance(expr, pyvex.expr.Get):
                assert type(expr.ty) is IRType
            if isinstance(expr, pyvex.expr.Const):
                assert type(expr.con.tag) is IRConstTag
                assert type(expr.con.type) is IRType
    assert {
        IRStmtTag.Ist_IMark,
        IRStmtTag.Ist_WrTmp,
        IRStmtTag.Ist_Put,
        IRStmtTag.Ist_Store,
        IRStmtTag.Ist_Exit,
    } <= seen
    assert irsb.typecheck()


def test_strings_are_coerced():
    a = pyvex.expr.RdTmp.get_instance(1)
    g = pyvex.expr.RdTmp.get_instance(2)

    assert pyvex.stmt.Store(a, a, "Iend_BE").end is IREndness.Iend_BE
    assert pyvex.stmt.LLSC(a, a, 1, "Iend_BE").end is IREndness.Iend_BE
    assert pyvex.stmt.StoreG("Iend_LE", a, a, g).end is IREndness.Iend_LE
    assert pyvex.stmt.MBE("Imbe_Fence").event is IRMBusEvent.Imbe_Fence
    assert pyvex.stmt.Exit(g, pyvex.const.U32(0), "Ijk_Call", 0).jk is IRJumpKind.Ijk_Call
    loadg = pyvex.stmt.LoadG("Iend_LE", "ILGop_16Sto32", 3, a, a, g)
    assert loadg.cvt is IRLoadGOp.ILGop_16Sto32
    assert loadg.cvt_types == (IRType.Ity_I16, IRType.Ity_I32)
    assert all(type(ty) is IRType for ty in loadg.cvt_types)
    assert pyvex.stmt.Dirty("f", g, (), 0, "Ifx_Read", a, 1, 0).mFx is IREffect.Ifx_Read

    assert pyvex.expr.Get(0, "Ity_I16").ty is IRType.Ity_I16
    assert pyvex.expr.Load("Iend_LE", "Ity_I8", a).ty is IRType.Ity_I8
    assert pyvex.expr.Unop("Iop_Not8", [a]).op is IROp.Iop_Not8
    assert pyvex.expr.Binop("Iop_Add8", [a, a]).op is IROp.Iop_Add8
    assert pyvex.expr.Triop("Iop_AddF64", [a, a, a]).op is IROp.Iop_AddF64
    assert pyvex.expr.Qop("Iop_MAddF64", [a, a, a, a]).op is IROp.Iop_MAddF64
    assert pyvex.expr.CCall("Ity_I32", None, ()).retty is IRType.Ity_I32
    assert pyvex.IRRegArray(0, "Ity_F64", 8).elemTy is IRType.Ity_F64

    # ops that only exist in pyvex stay strings, and still typecheck
    mod = pyvex.expr.Binop("Iop_Mod32", [a, a])
    assert type(mod.op) is str
    assert pyvex.expr.op_arg_types(mod.op) == (IRType.Ity_I32, (IRType.Ity_I32, IRType.Ity_I32))

    tyenv = pyvex.IRTypeEnv(pyvex.ARCH_X86)
    tyenv.add("Ity_I32")
    assert tyenv.types == [IRType.Ity_I32] and type(tyenv.types[0]) is IRType
    assert tyenv.wordty is IRType.Ity_I32

    irsb = pyvex.IRSB.empty_block(pyvex.ARCH_X86, 0, jumpkind="Ijk_Boring")
    assert irsb.jumpkind is IRJumpKind.Ijk_Boring


def test_hash_and_equality_are_independent_of_representation():
    a = pyvex.expr.RdTmp.get_instance(1)
    from_str = pyvex.stmt.Store(a, a, "Iend_LE")
    from_enum = pyvex.stmt.Store(a, a, IREndness.Iend_LE)
    # an attribute assigned after construction is not coerced
    assigned = pyvex.stmt.Store(a, a, IREndness.Iend_BE)
    assigned.end = "Iend_LE"
    assert type(assigned.end) is str

    assert from_str == from_enum == assigned
    assert hash(from_str) == hash(from_enum) == hash(assigned)
    # the hash must be the stable one of the string, not the per-process hash of the enum member
    assert pyvex.utils.stable_hash((IREndness.Iend_LE,)) == pyvex.utils.stable_hash(("Iend_LE",))


def test_const_classes():
    assert pyvex.const.U32.type is IRType.Ity_I32
    assert pyvex.const.U32.tag is IRConstTag.Ico_U32
    assert pyvex.const.vex_int_class(128).type is IRType.Ity_I128
    assert pyvex.const.vex_int_class(128).tag is IRConstTag.Ico_U128
    # no such type in libVEX
    assert pyvex.const.vex_int_class(24).type == "Ity_I24"
    assert pyvex.const.ty_to_const_class(IRType.Ity_I64) is pyvex.const.U64
    assert pyvex.const.tag_to_const_class(IRConstTag.Ico_U64) is pyvex.const.U64
    assert pyvex.const.get_type_size(IRType.Ity_V256) == 256


def test_arch_enums():
    assert pyvex.ARCH_AMD64.vex_arch is VexArch.VexArchAMD64
    assert pyvex.ARCH_AMD64.memory_endness is IREndness.Iend_LE
    assert pyvex.ARCH_PPC32.memory_endness is IREndness.Iend_BE
    assert pyvex.ARCH_PPC32.vex_archinfo["endness"] is VexEndness.VexEndnessBE
    assert pyvex.ARCH_AMD64.vex_archinfo["endness"] is VexEndness.VexEndnessLE
    assert pyvex.vex_endness_from_string("VexEndnessBE") is VexEndness.VexEndnessBE
    assert pyvex.vex_endness_from_string("VexEndnessBE") == pvc.VexEndnessBE


def test_data_ref_types():
    # mov rax, [rip+0x10]
    irsb = pyvex.lift(bytes.fromhex("488b0510000000"), 0x1000, pyvex.ARCH_AMD64, collect_data_refs=True)
    assert irsb.data_refs
    for ref in irsb.data_refs:
        assert type(ref.data_type) is DataRefTypes
    assert irsb.data_refs[0].data_type is DataRefTypes.Dt_Integer
    assert irsb.data_refs[0].data_type_str == "integer"
    assert pyvex.data_ref.data_ref_type_str(0x9003) == "integer(store)"
    assert pyvex.data_ref.data_ref_type_str(0) == "INVALID"


def test_gymrat_helpers():
    from pyvex.lifting.util import JumpKind, Type

    assert JumpKind.Boring is IRJumpKind.Ijk_Boring
    assert Type.int_32 is IRType.Ity_I32
    assert Type.ieee_float_64 is IRType.Ity_F64
    assert Type.int_24 == "Ity_I24"
