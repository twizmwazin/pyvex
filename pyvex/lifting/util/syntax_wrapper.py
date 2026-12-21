from __future__ import annotations

import functools
from collections.abc import Callable, Sequence
from typing import Any, Concatenate, Protocol, overload

from pyvex.const import get_type_size
from pyvex.expr import Const, IRExpr, RdTmp

from .vex_helper import IRSBCustomizer, Type


class _ParamChecker(Protocol):
    """
    What checkparams does to a method: each argument may then also be an int.
    """

    @overload
    def __call__[R](self, fn: Callable[[VexValue], R], /) -> Callable[[VexValue], R]: ...
    @overload
    def __call__[R](self, fn: Callable[[VexValue, VexValue], R], /) -> Callable[[VexValue, VexValue | int], R]: ...
    @overload
    def __call__[R](
        self, fn: Callable[[VexValue, VexValue, VexValue], R], /
    ) -> Callable[[VexValue, VexValue | int, VexValue | int], R]: ...


def checkparams(rhstype: str | None = None) -> _ParamChecker:
    def decorator[R](fn: Callable[..., R]) -> Callable[..., R]:
        @functools.wraps(fn)
        def inner_decorator(self: VexValue, *args: object, **kwargs: Any) -> R:
            irsb_cs = {a.irsb_c for a in list(args) + [self] if isinstance(a, VexValue)}  # pylint: disable=no-member
            assert len(irsb_cs) == 1, "All VexValues must belong to the same irsb_c"
            converted: list[VexValue] = []
            for arg in args:
                if isinstance(arg, int):
                    thetype = rhstype if rhstype else self.ty
                    converted.append(VexValue.Constant(self.irsb_c, arg, thetype))
                elif isinstance(arg, VexValue):
                    converted.append(arg)
                else:
                    raise Exception("Cannot convert param %s" % str(arg))
            return fn(self, *converted, **kwargs)

        return inner_decorator

    return decorator


def vvifyresults[**P](f: Callable[Concatenate[VexValue, P], IRExpr]) -> Callable[Concatenate[VexValue, P], VexValue]:
    @functools.wraps(f)
    def decor(self: VexValue, *args: P.args, **kwargs: P.kwargs) -> VexValue:
        returned = f(self, *args, **kwargs)
        assert isinstance(returned, RdTmp) or isinstance(returned, Const)
        return VexValue(self.irsb_c, returned)

    return decor


class VexValue:
    def __init__(self, irsb_c: IRSBCustomizer, rdt: RdTmp | Const, signed: bool = False):
        self.irsb_c = irsb_c
        self.ty = self.irsb_c.get_type(rdt)
        self.rdt = rdt
        self.width = get_type_size(self.ty)
        self._is_signed = signed

    @property
    def value(self) -> int:
        if isinstance(self.rdt, Const):
            return self.rdt.con.value
        else:
            raise ValueError("Non-constant VexValue has no value property")

    @property
    def signed(self) -> VexValue:
        return VexValue(self.irsb_c, self.rdt, True)

    @vvifyresults
    def widen_unsigned(self, ty: str) -> IRExpr:
        return self.irsb_c.op_widen_int_unsigned(self.rdt, ty)

    @vvifyresults
    def cast_to(self, ty: str, signed: bool = False, high: bool = False) -> IRExpr:
        return self.irsb_c.cast_to(self.rdt, ty, signed=signed, high=high)

    @vvifyresults
    def widen_signed(self, ty: str) -> IRExpr:
        return self.irsb_c.op_widen_int_signed(self.rdt, ty)

    @vvifyresults
    def narrow_high(self, ty: str) -> IRExpr:
        return self.irsb_c.op_narrow_int(self.rdt, ty, high_half=True)

    @vvifyresults
    def narrow_low(self, ty: str) -> IRExpr:
        return self.irsb_c.op_narrow_int(self.rdt, ty, high_half=False)

    # TODO at some point extend this to Vex nonconstants
    @overload
    def __getitem__(self, idx: int) -> VexValue: ...
    @overload
    def __getitem__(self, idx: slice) -> list[VexValue]: ...
    def __getitem__(self, idx: int | slice) -> VexValue | list[VexValue]:
        def getb(i: IRExpr) -> VexValue:
            return VexValue(self.irsb_c, self.irsb_c.get_bit(self.rdt, i))

        def makeconstant(x: int) -> RdTmp | Const:
            return VexValue.Constant(self.irsb_c, x, Type.int_8).rdt

        if not isinstance(idx, slice):
            actualindex = slice(idx).indices(self.width)[1]
            return getb(makeconstant(actualindex))
        else:
            return [getb(makeconstant(i)) for i in range(*idx.indices(self.width))]

    def __setitem__(self, idx: VexValue | int, bval: VexValue | int) -> None:
        setted = self.set_bit(idx, bval)
        self.__init__(setted.irsb_c, setted.rdt)

    @checkparams(rhstype=Type.int_8)
    @vvifyresults
    def set_bit(self, idx: VexValue, bval: VexValue) -> IRExpr:
        return self.irsb_c.set_bit(self.rdt, idx.rdt, bval.rdt)

    @vvifyresults
    def set_bits(self, idxsandvals: Sequence[tuple[VexValue, VexValue]]) -> IRExpr:
        return self.irsb_c.set_bits(self.rdt, [(i.cast_to(Type.int_8).rdt, b.rdt) for i, b in idxsandvals])

    @checkparams()
    @vvifyresults
    def ite(self, iftrue: VexValue, iffalse: VexValue) -> IRExpr:
        onebitcond = self.cast_to(Type.int_1)
        return self.irsb_c.ite(onebitcond.rdt, iftrue.rdt, iffalse.rdt)

    @checkparams()
    @vvifyresults
    def sar(self, right: VexValue) -> IRExpr:
        """
        `v.sar(r)` should do arithmetic shift right of `v` by `r`

        :param right:VexValue value to shift by
        :return: VexValue - result of a shift
        """
        return self.irsb_c.op_sar(self.rdt, right.rdt)

    @checkparams()
    @vvifyresults
    def __add__(self, right: VexValue) -> IRExpr:
        return self.irsb_c.op_add(self.rdt, right.rdt)

    @checkparams()
    def __radd__(self, left: VexValue) -> VexValue:
        return self + left

    @checkparams()
    @vvifyresults
    def __sub__(self, right: VexValue) -> IRExpr:
        return self.irsb_c.op_sub(self.rdt, right.rdt)

    @checkparams()
    def __rsub__(self, left: VexValue) -> VexValue:
        return left - self

    @checkparams()
    @vvifyresults
    def __div__(self, right: VexValue) -> IRExpr:
        if self._is_signed:
            return self.irsb_c.op_sdiv(self.rdt, right.rdt)
        else:
            return self.irsb_c.op_udiv(self.rdt, right.rdt)

    @checkparams()
    def __rdiv__(self, left: VexValue) -> VexValue:
        return left // self

    @checkparams()
    def __floordiv__(self, right: VexValue) -> VexValue:  # Note: nonprimitive
        return self.__div__(right)

    @checkparams()
    def __rfloordiv__(self, left: VexValue) -> VexValue:
        return left // self

    @checkparams()
    def __truediv__(self, right: VexValue) -> VexValue:  # Note: nonprimitive
        return self // right

    @checkparams()
    def __rtruediv__(self, left: VexValue) -> VexValue:
        return left // self

    @checkparams()
    @vvifyresults
    def __and__(self, right: VexValue) -> IRExpr:
        return self.irsb_c.op_and(self.rdt, right.rdt)

    @checkparams()
    def __rand__(self, left: VexValue) -> VexValue:
        return left & self

    @checkparams()
    @vvifyresults
    def _cmp_eq(self, right: VexValue) -> IRExpr:
        return self.irsb_c.op_cmp_eq(self.rdt, right.rdt)

    @checkparams()
    @vvifyresults
    def _cmp_ne(self, other: VexValue) -> IRExpr:
        return self.irsb_c.op_cmp_ne(self.rdt, other.rdt)

    # == and != build a comparison expression instead of answering with a bool,
    # which is the point of the wrapper. An override of object.__eq__ can only
    # say so by returning Any; the result is always a VexValue.
    def __eq__(self, right: Any) -> Any:
        return self._cmp_eq(right)

    def __ne__(self, other: Any) -> Any:
        return self._cmp_ne(other)

    @checkparams()
    @vvifyresults
    def __invert__(self) -> IRExpr:
        return self.irsb_c.op_not(self.rdt)

    @checkparams()
    @vvifyresults
    def __le__(self, right: VexValue) -> IRExpr:
        if self._is_signed:
            return self.irsb_c.op_cmp_sle(self.rdt, right.rdt)
        else:
            return self.irsb_c.op_cmp_ule(self.rdt, right.rdt)

    @checkparams()
    @vvifyresults
    def __gt__(self, other: VexValue) -> IRExpr:
        if self._is_signed:
            return self.irsb_c.op_cmp_sgt(self.rdt, other.rdt)
        else:
            return self.irsb_c.op_cmp_ugt(self.rdt, other.rdt)

    @checkparams()
    @vvifyresults
    def __ge__(self, right: VexValue) -> IRExpr:
        if self._is_signed:
            return self.irsb_c.op_cmp_sge(self.rdt, right.rdt)
        else:
            return self.irsb_c.op_cmp_uge(self.rdt, right.rdt)

    @checkparams(rhstype=Type.int_8)
    @vvifyresults
    def __lshift__(self, right: VexValue) -> IRExpr:  # TODO put better type inference in irsb_c so we can have rlshift
        """
        logical shift left
        """
        return self.irsb_c.op_shl(self.rdt, right.rdt)

    @checkparams()
    @vvifyresults
    def __lt__(self, right: VexValue) -> IRExpr:
        if self._is_signed:
            return self.irsb_c.op_cmp_slt(self.rdt, right.rdt)
        else:
            return self.irsb_c.op_cmp_ult(self.rdt, right.rdt)

    @checkparams()
    @vvifyresults
    def __mod__(self, right: VexValue) -> IRExpr:  # Note: nonprimitive
        return self.irsb_c.op_mod(self.rdt, right.rdt)

    @checkparams()
    def __rmod__(self, left: VexValue) -> VexValue:
        return left % self

    @checkparams()
    @vvifyresults
    def __mul__(self, right: VexValue) -> IRExpr:
        if self._is_signed:
            return self.irsb_c.op_smul(self.rdt, right.rdt)
        else:
            return self.irsb_c.op_umul(self.rdt, right.rdt)

    @checkparams()
    def __rmul__(self, left: VexValue) -> VexValue:
        return left * self

    @checkparams()
    @vvifyresults
    def __neg__(self) -> IRExpr:  # Note: nonprimitive
        if not self._is_signed:
            raise Exception("Number is unsigned, cannot change sign!")
        else:
            return (0 - self).rdt

    @checkparams()
    @vvifyresults
    def __or__(self, right: VexValue) -> IRExpr:
        return self.irsb_c.op_or(self.rdt, right.rdt)

    def __ror__(self, left: VexValue | int) -> VexValue:
        return self | left

    @checkparams()
    @vvifyresults
    def __pos__(self) -> IRExpr:
        return self.rdt

    @checkparams(rhstype=Type.int_8)
    @vvifyresults
    def __rshift__(self, right: VexValue) -> IRExpr:
        """
        logical shift right
        """
        return self.irsb_c.op_shr(self.rdt, right.rdt)

    @checkparams()
    def __rlshift__(self, left: VexValue) -> VexValue:
        return left << self

    @checkparams()
    def __rrshift__(self, left: VexValue) -> VexValue:
        return left >> self

    @checkparams()
    @vvifyresults
    def __xor__(self, right: VexValue) -> IRExpr:
        return self.irsb_c.op_xor(self.rdt, right.rdt)

    def __rxor__(self, left: VexValue | int) -> VexValue:
        return self ^ left

    @classmethod
    def Constant(cls, irsb_c: IRSBCustomizer, val: int, ty: str) -> VexValue:
        """
        Creates a constant as a VexValue
        :param irsb_c: The IRSBCustomizer to use
        :param val: The value, as an integer
        :param ty: The type of the resulting VexValue
        :return: a VexValue
        """
        assert not (isinstance(val, VexValue) or isinstance(val, IRExpr))
        rdt = irsb_c.mkconst(val, ty)
        return cls(irsb_c, rdt)
