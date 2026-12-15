import pyvex
from pyvex.enums import (
    DataRefTypes,
    VexEndness,
    VexRegisterUpdates,
)
from pyvex.native import pvc


def test_int_enums_match_libvex():
    for enum in (VexEndness, VexRegisterUpdates, DataRefTypes):
        assert {m.name: m.value for m in enum} == pvc.enums[enum.__name__]


def test_vexendness():
    assert pyvex.ARCH_PPC32.vex_archinfo["endness"] is VexEndness.VexEndnessBE
    assert pyvex.ARCH_AMD64.vex_archinfo["endness"] is VexEndness.VexEndnessLE
    assert pyvex.vex_endness_from_string("VexEndnessBE") is VexEndness.VexEndnessBE
    assert pyvex.vex_endness_from_string("VexEndnessBE") == pvc.VexEndnessBE
    # a big-endian guest still lifts with the enum in its archinfo: blr
    assert pyvex.lift(bytes.fromhex("4e800020"), 0, pyvex.ARCH_PPC32).jumpkind == "Ijk_Ret"


def test_vexregisterupdates():
    from pyvex.lifting import libvex

    assert libvex.VexRegisterUpdates is VexRegisterUpdates
    assert VexRegisterUpdates.VexRegUpdUnwindregsAtMemAccess == 0x702
    for cross_insn_opt in (True, False):
        irsb = pyvex.lift(bytes.fromhex("4889d8c3"), 0, pyvex.ARCH_AMD64, cross_insn_opt=cross_insn_opt)
        assert irsb.instructions == 2


def test_data_ref_types():
    # mov rax, [rip+0x10]
    irsb = pyvex.lift(bytes.fromhex("488b0510000000"), 0x1000, pyvex.ARCH_AMD64, collect_data_refs=True)
    assert irsb.data_refs
    for ref in irsb.data_refs:
        assert type(ref.data_type) is DataRefTypes
    assert irsb.data_refs[0].data_type is DataRefTypes.Dt_Integer
    assert irsb.data_refs[0].data_type_str == "integer"
    assert "integer" in repr(irsb.data_refs[0])
    assert pyvex.data_ref.data_ref_type_str(0x9003) == "integer(store)"
    assert pyvex.data_ref.data_ref_type_str(DataRefTypes.Dt_FP) == "fp"
    assert pyvex.data_ref.data_ref_type_str(0) == "INVALID"
    # values that aren't DataRefTypes are kept as they are
    assert pyvex.data_ref.DataRef(0, 0, 0, 0, 0).data_type_str == "INVALID"
