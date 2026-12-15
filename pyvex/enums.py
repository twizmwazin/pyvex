from enum import IntEnum, StrEnum, auto
from typing import Any, Self, TypeVar

from .native import pvc
from .utils import stable_hash


class VEXObject:
    """
    The base class for Vex types.
    """

    __slots__: list[str] = []

    def __eq__(self, other):
        if not isinstance(other, type(self)):
            return False
        # compare values in slots
        for slot in self.__slots__:
            if getattr(self, slot) != getattr(other, slot):
                return False
        return True

    def __hash__(self):
        values = [getattr(self, slot) for slot in self.__slots__]
        for i, lst_val in enumerate(values):
            if isinstance(lst_val, list):
                values[i] = tuple(lst_val)
        return stable_hash(tuple([type(self)] + values))


_T = TypeVar("_T")


class VEXStrEnum(StrEnum):
    """
    Base class for the VEX enums that pyvex represents by name.

    Each member is named after its C enumerator and has that name as its value, so members are interchangeable with
    the plain "VEX enum strings" that pyvex has historically used: ``IRType.Ity_I32 == "Ity_I32"``, both hash the same,
    and all of the string methods work.
    """

    @staticmethod
    def _generate_next_value_(name, start, count, last_values):
        return name

    @classmethod
    def coerce(cls, value: _T) -> Self | _T:
        """
        Convert an enum string to the corresponding member of this enum.

        Anything that does not name a member of this enum is returned unchanged, since pyvex permits names that do not
        exist in libVEX in some places, e.g. integer types of arbitrary width such as ``Ity_I24``, or the ``Iop_Mod*``
        ops.
        """
        return cls._value2member_map_.get(value, value)  # type: ignore[return-value]

    @property
    def vex_int(self) -> int:
        """
        The integer value of this enumerator in libVEX.
        """
        return enums_to_ints[self]


class IRType(VEXStrEnum):
    """
    The type of an IR value.
    """

    Ity_INVALID = auto()
    Ity_I1 = auto()
    Ity_I8 = auto()
    Ity_I16 = auto()
    Ity_I32 = auto()
    Ity_I64 = auto()
    Ity_I128 = auto()
    Ity_F16 = auto()
    Ity_F32 = auto()
    Ity_F64 = auto()
    Ity_D32 = auto()
    Ity_D64 = auto()
    Ity_D128 = auto()
    Ity_F128 = auto()
    Ity_V128 = auto()
    Ity_V256 = auto()
    Ity_V512 = auto()


class IREndness(VEXStrEnum):
    """
    The endness of a memory access.
    """

    Iend_LE = auto()
    Iend_BE = auto()


class IRConstTag(VEXStrEnum):
    """
    The kind of an :class:`pyvex.const.IRConst`.
    """

    Ico_U1 = auto()
    Ico_U8 = auto()
    Ico_U16 = auto()
    Ico_U32 = auto()
    Ico_U64 = auto()
    Ico_U128 = auto()
    Ico_F32 = auto()
    Ico_F32i = auto()
    Ico_F64 = auto()
    Ico_F64i = auto()
    Ico_V128 = auto()
    Ico_V256 = auto()
    Ico_V512 = auto()


class IRExprTag(VEXStrEnum):
    """
    The kind of an :class:`pyvex.expr.IRExpr`.
    """

    Iex_Binder = auto()
    Iex_Get = auto()
    Iex_GetI = auto()
    Iex_RdTmp = auto()
    Iex_Qop = auto()
    Iex_Triop = auto()
    Iex_Binop = auto()
    Iex_Unop = auto()
    Iex_Load = auto()
    Iex_Const = auto()
    Iex_ITE = auto()
    Iex_CCall = auto()
    Iex_VECRET = auto()
    Iex_GSPTR = auto()


class IRStmtTag(VEXStrEnum):
    """
    The kind of an :class:`pyvex.stmt.IRStmt`.
    """

    Ist_NoOp = auto()
    Ist_IMark = auto()
    Ist_AbiHint = auto()
    Ist_Put = auto()
    Ist_PutI = auto()
    Ist_WrTmp = auto()
    Ist_Store = auto()
    Ist_LoadG = auto()
    Ist_StoreG = auto()
    Ist_CAS = auto()
    Ist_LLSC = auto()
    Ist_Dirty = auto()
    Ist_MBE = auto()
    Ist_Exit = auto()


class IRJumpKind(VEXStrEnum):
    """
    The kind of a control flow transfer out of an IRSB.
    """

    Ijk_INVALID = auto()
    Ijk_Boring = auto()
    Ijk_Call = auto()
    Ijk_Ret = auto()
    Ijk_ClientReq = auto()
    Ijk_Yield = auto()
    Ijk_EmWarn = auto()
    Ijk_EmFail = auto()
    Ijk_NoDecode = auto()
    Ijk_MapFail = auto()
    Ijk_InvalICache = auto()
    Ijk_FlushDCache = auto()
    Ijk_NoRedir = auto()
    Ijk_SigILL = auto()
    Ijk_SigTRAP = auto()
    Ijk_SigSEGV = auto()
    Ijk_SigBUS = auto()
    Ijk_SigFPE = auto()
    Ijk_SigFPE_IntDiv = auto()
    Ijk_SigFPE_IntOvf = auto()
    Ijk_Privileged = auto()
    Ijk_Sys_syscall = auto()
    Ijk_Sys_int = auto()
    Ijk_Sys_int32 = auto()
    Ijk_Sys_int128 = auto()
    Ijk_Sys_int129 = auto()
    Ijk_Sys_int130 = auto()
    Ijk_Sys_int145 = auto()
    Ijk_Sys_int210 = auto()
    Ijk_Sys_sysenter = auto()
    Ijk_Extension = auto()


class IREffect(VEXStrEnum):
    """
    The effect of a dirty helper call on memory or guest state.
    """

    Ifx_None = auto()
    Ifx_Read = auto()
    Ifx_Write = auto()
    Ifx_Modify = auto()


class IRMBusEvent(VEXStrEnum):
    """
    A memory bus event.
    """

    Imbe_Fence = auto()
    Imbe_CancelReservation = auto()


class IRLoadGOp(VEXStrEnum):
    """
    The conversion applied to the value read by a guarded load.
    """

    ILGop_INVALID = auto()
    ILGop_IdentV128 = auto()
    ILGop_Ident64 = auto()
    ILGop_Ident32 = auto()
    ILGop_Ident16 = auto()
    ILGop_Ident8 = auto()
    ILGop_16Uto32 = auto()
    ILGop_16Sto32 = auto()
    ILGop_8Uto32 = auto()
    ILGop_8Sto32 = auto()


class VexArch(VEXStrEnum):
    """
    An architecture supported by libVEX.
    """

    VexArch_INVALID = auto()
    VexArchX86 = auto()
    VexArchAMD64 = auto()
    VexArchARM = auto()
    VexArchARM64 = auto()
    VexArchPPC32 = auto()
    VexArchPPC64 = auto()
    VexArchS390X = auto()
    VexArchMIPS32 = auto()
    VexArchMIPS64 = auto()
    VexArchNANOMIPS = auto()
    VexArchRISCV64 = auto()


# IROp has more than a thousand members, so it lives in a generated file of its own.
from ._irop import IROp  # noqa: E402


class VexEndness(IntEnum):
    """
    The endness of a libVEX guest, as passed to libVEX in the archinfo.
    """

    VexEndness_INVALID = pvc.VexEndness_INVALID
    VexEndnessLE = pvc.VexEndnessLE
    VexEndnessBE = pvc.VexEndnessBE


class VexRegisterUpdates(IntEnum):
    """
    How precisely libVEX should keep the guest state up to date.
    """

    VexRegUpd_INVALID = pvc.VexRegUpd_INVALID
    VexRegUpdSpAtMemAccess = pvc.VexRegUpdSpAtMemAccess
    VexRegUpdUnwindregsAtMemAccess = pvc.VexRegUpdUnwindregsAtMemAccess
    VexRegUpdAllregsAtMemAccess = pvc.VexRegUpdAllregsAtMemAccess
    VexRegUpdAllregsAtEachInsn = pvc.VexRegUpdAllregsAtEachInsn
    VexRegUpdLdAllregsAtEachInsn = pvc.VexRegUpdLdAllregsAtEachInsn


class DataRefTypes(IntEnum):
    """
    The type of the data that a :class:`pyvex.data_ref.DataRef` refers to.
    """

    Dt_Unknown = pvc.Dt_Unknown
    Dt_Integer = pvc.Dt_Integer
    Dt_FP = pvc.Dt_FP
    Dt_StoreInteger = pvc.Dt_StoreInteger


_STR_ENUMS: tuple[type[VEXStrEnum], ...] = (
    IRType,
    IREndness,
    IRConstTag,
    IRExprTag,
    IRStmtTag,
    IRJumpKind,
    IREffect,
    IRMBusEvent,
    IRLoadGOp,
    IROp,
    VexArch,
)
#: The enums above whose members stand in for VEX enum strings, by the name of the C enum they mirror.
STR_ENUMS: dict[str, type[VEXStrEnum]] = {cls.__name__: cls for cls in _STR_ENUMS}


class _Passthrough(dict):
    """
    A dict that maps the keys it doesn't have to themselves.
    """

    def __missing__(self, key):
        return key


# The enums are consulted for every statement and expression that is created, so replace the generic implementation of
# coerce with a plain dictionary lookup.
for _enum in _STR_ENUMS:
    _enum.coerce = _Passthrough(_enum._value2member_map_).__getitem__  # type: ignore[method-assign, assignment]
del _enum


class IRCallee(VEXObject):
    """
    Describes a helper function to call.
    """

    __slots__ = ["regparms", "name", "mcx_mask"]

    def __init__(self, regparms, name, mcx_mask):
        VEXObject.__init__(self)
        self.regparms = regparms
        self.name = name
        self.mcx_mask = mcx_mask

    def __str__(self):
        return str(self.name)

    @staticmethod
    def _from_c(c_callee):
        return IRCallee(
            c_callee.regparms,
            c_callee.name,
            c_callee.mcx_mask,
        )


class IRRegArray(VEXObject):
    """
    A section of the guest state that we want te be able to index at run time, so as to be able to describe indexed or
    rotating register files on the guest.

    :ivar int base:     The offset into the state that this array starts
    :ivar IRType elemTy: The type of the elements in this array
    :ivar int nElems:   The number of elements in this array
    """

    __slots__ = ["base", "elemTy", "nElems"]

    def __init__(self, base, elemTy, nElems):
        VEXObject.__init__(self)
        self.base = base
        self.elemTy = IRType.coerce(elemTy)
        self.nElems = nElems

    def __str__(self):
        return "%s:%sx%d" % (self.base, self.elemTy[4:], self.nElems)

    @staticmethod
    def _from_c(c_arr):
        return IRRegArray(c_arr.base, get_enum_from_int(c_arr.elemTy, "IRType"), c_arr.nElems)


ints_to_enums: dict[int, str] = {}
enums_to_ints: dict[str, int] = {}
irop_enums_to_ints: dict[str, int] = {}
will_be_overwritten = ["Ircr_GT", "Ircr_LT", "IRICB_vbit", "IRICB_iropt", "Iop_FIRST_EVEX"]

# Per-enum-type int -> name tables, built from the C enums themselves.
# Unlike the flat ints_to_enums map, these cannot suffer cross-enum integer
# collisions (e.g. Ircr_GT vs Irrm_NEAREST, both 0), so lookups made at a site
# that knows which C enum a value belongs to should use these.  The "IROp"
# table additionally folds in the members of the separate IROp_EVEX enum
# (AVX-512 ops), which continue IROp's integer space.
type_ints_to_enums: dict[str | type[VEXStrEnum], dict[int, str]] = {}

# Enum member names that are range markers rather than real members; they
# alias real members' integer values and lose any name conflict.
_SENTINEL_NAMES = frozenset(["Iop_FIRST_EVEX", "Iop_LAST_NOT_EVEX", "Iop_LAST"])


def _build_type_tables():
    for name, members in pvc.enums.items():
        if not name:
            continue  # enums without a type name
        table = type_ints_to_enums.setdefault(name, {})
        for member, value in sorted(members.items()):
            if value in table and member in _SENTINEL_NAMES:
                continue
            if value in table and table[value] not in _SENTINEL_NAMES:
                continue  # first (alphabetically) real name wins
            table[value] = member
    # IROp_EVEX continues the IROp integer space; expose one op namespace.
    if "IROp_EVEX" in type_ints_to_enums:
        evex = type_ints_to_enums.pop("IROp_EVEX")
        irop = type_ints_to_enums["IROp"]
        for value, member in evex.items():
            if value not in irop:
                irop[value] = member
    # Hand out enum members rather than bare names wherever we have an enum.
    members = {member.value: member for enum in STR_ENUMS.values() for member in enum}
    for table in (ints_to_enums, *type_ints_to_enums.values()):
        for value, name in list(table.items()):
            table[value] = members.get(name, name)
    # The tables can be looked up by the Python enum as well as by the name of the C enum.
    for name, enum in STR_ENUMS.items():
        type_ints_to_enums[enum] = type_ints_to_enums[name]


def get_enum_from_int(i, enum_type=None):
    """
    Translate a VEX enum value to its name. The result is a member of the corresponding Python enum (e.g.
    :class:`IRType`) if there is one, and a plain string otherwise.

    :param enum_type: The C enum type ``i`` belongs to, as its name (e.g.
                      ``"IROp"``, ``"IRType"``) or as the Python enum
                      mirroring it (e.g. ``IROp``, ``IRType``).  When given,
                      the lookup uses that enum's own table and cannot be
                      confused by another enum reusing the same integer.  When
                      omitted, the legacy flat table is used.
    """
    if enum_type is not None:
        return type_ints_to_enums[enum_type][i]
    return ints_to_enums[i]


def get_int_from_enum(e):
    """
    Translate a VEX enum name, or a member of one of the Python enums mirroring them, to its value in libVEX.
    """
    return enums_to_ints[e]


_add_enum_counter = 0


def _add_enum(s, i=None):  # TODO get rid of this
    global _add_enum_counter  # pylint: disable=global-statement
    if i is None:
        while _add_enum_counter in ints_to_enums:
            _add_enum_counter += 1
        i = _add_enum_counter
        _add_enum_counter += 1  # Update for the next iteration
    if i in ints_to_enums:
        prev = ints_to_enums[i]
        is_op, prev_is_op = s.startswith("Iop_"), prev.startswith("Iop_")
        if prev not in will_be_overwritten:
            if s in _SENTINEL_NAMES or prev in _SENTINEL_NAMES:
                pass  # range markers may alias real members; ignore
            elif is_op != prev_is_op:
                # The EVEX ops continue IROp's integer space past 0x1900 and so
                # overlap IRExprTag.  Ops are always looked up through the
                # per-type tables, so the flat table keeps the tag name.
                pass
            else:
                raise ValueError("Enum with intkey %d already present" % i)
        if s in _SENTINEL_NAMES or (is_op and not prev_is_op):
            # Keep the already-registered name in the flat table.
            enums_to_ints[s] = i
            if is_op:
                irop_enums_to_ints[s] = i
            return
        if prev_is_op and not is_op:
            enums_to_ints[s] = i
            ints_to_enums[i] = s
            return
    enums_to_ints[s] = i
    ints_to_enums[i] = s
    if s.startswith("Iop_"):
        irop_enums_to_ints[s] = i


for _name, _value in sorted(item for members in pvc.enums.values() for item in members.items()):
    _add_enum(_name, _value)

_build_type_tables()


def vex_endness_from_string(endness_str: str) -> VexEndness:
    return VexEndness[endness_str]


def default_vex_archinfo() -> dict[str, Any]:
    return {
        "hwcaps": 0,
        "endness": VexEndness.VexEndnessLE,
        "ppc_icache_line_szB": 0,
        "ppc_dcbz_szB": 0,
        "ppc_dcbzl_szB": 0,
        "arm64_dMinLine_lg2_szB": 0,
        "arm64_iMinLine_lg2_szB": 0,
        "hwcache_info": {
            "num_levels": 0,
            "num_caches": 0,
            "caches": None,
            "icaches_maintain_coherence": True,
        },
        "x86_cr0": 0xFFFFFFFF,
    }
