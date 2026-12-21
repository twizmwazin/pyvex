import pyvex
from pyvex.expr import Binop, Const, RdTmp
from pyvex.lifting.util import Type
from pyvex.lifting.util.syntax_wrapper import VexValue
from pyvex.lifting.util.vex_helper import IRSBCustomizer
from pyvex.stmt import WrTmp


def _customizer() -> IRSBCustomizer:
    return IRSBCustomizer(pyvex.IRSB.empty_block(pyvex.ARCH_AMD64, 0))


def _defining_expr(irsb_c: IRSBCustomizer, tmp: RdTmp):
    for stmt in irsb_c.irsb.statements:
        if isinstance(stmt, WrTmp) and stmt.tmp == tmp.tmp:
            return stmt.data
    raise AssertionError("tmp %d is never written" % tmp.tmp)


def test_get_msb_shifts_by_the_top_bit():
    irsb_c = _customizer()
    value = irsb_c.mkconst(0x80000000, Type.int_32)

    msb = irsb_c.get_msb(value, Type.int_32)

    masked = _defining_expr(irsb_c, msb)
    assert isinstance(masked, Binop) and masked.op == "Iop_And32"
    shifted = _defining_expr(irsb_c, masked.args[1])
    assert isinstance(shifted, Binop) and shifted.op == "Iop_Shr32"
    assert isinstance(shifted.args[1], Const) and shifted.args[1].con.value == 31


def test_set_bits_takes_a_list_of_pairs():
    irsb_c = _customizer()
    value = VexValue.Constant(irsb_c, 0, Type.int_32)
    one = VexValue.Constant(irsb_c, 1, Type.int_32)

    result = value.set_bits([(VexValue.Constant(irsb_c, 3, Type.int_8), one)])

    assert isinstance(result, VexValue)
    assert result.ty == Type.int_32


def test_negating_a_signed_value_subtracts_it_from_zero():
    irsb_c = _customizer()
    value = VexValue.Constant(irsb_c, 5, Type.int_32).signed

    result = -value

    assert isinstance(result, VexValue)
    sub = _defining_expr(irsb_c, result.rdt)
    assert isinstance(sub, Binop) and sub.op == "Iop_Sub32"
    assert isinstance(sub.args[0], Const) and sub.args[0].con.value == 0


def test_unary_plus_gives_back_the_same_value():
    irsb_c = _customizer()
    value = VexValue.Constant(irsb_c, 5, Type.int_32)

    result = +value

    assert isinstance(result, VexValue)
    assert result.rdt is value.rdt
