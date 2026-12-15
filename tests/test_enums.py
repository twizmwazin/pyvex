import copy
import pickle

import pyvex
from pyvex.enums import (
    STR_ENUMS,
    IRConstTag,
    IRExprTag,
    IRStmtTag,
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


def test_tags_lifted():
    seen = set()
    for stmt in lifted().statements:
        assert type(stmt.tag) is IRStmtTag
        seen.add(stmt.tag)
        for expr in stmt.expressions:
            assert type(expr.tag) is IRExprTag
            seen.add(expr.tag)
            if isinstance(expr, pyvex.expr.Const):
                assert type(expr.con.tag) is IRConstTag
    assert {
        IRStmtTag.Ist_IMark,
        IRStmtTag.Ist_WrTmp,
        IRStmtTag.Ist_Put,
        IRStmtTag.Ist_Store,
        IRStmtTag.Ist_Exit,
    } <= seen
    assert {
        IRExprTag.Iex_Get,
        IRExprTag.Iex_RdTmp,
        IRExprTag.Iex_Load,
        IRExprTag.Iex_Const,
        IRExprTag.Iex_Binop,
    } <= seen


def test_tags_of_classes():
    for tag, cls in pyvex.stmt.tag_to_stmt_mapping.items():
        assert type(tag) is IRStmtTag and cls.tag is tag
        assert pyvex.stmt.tag_to_stmt_class(str(tag)) is cls
    assert set(pyvex.stmt.tag_to_stmt_mapping) == set(IRStmtTag)
    for tag, cls in pyvex.expr.tag_to_expr_mapping.items():
        assert type(tag) is IRExprTag and cls.tag is tag
        assert pyvex.expr.tag_to_expr_class(str(tag)) is cls
    assert set(pyvex.expr.tag_to_expr_mapping) == set(IRExprTag)
    for cls in pyvex.const.predefined_types:
        assert type(cls.tag) is IRConstTag
        assert pyvex.const.tag_to_const_class(str(cls.tag)) is cls
        assert pyvex.const.tag_to_const_class(cls.tag) is cls
    assert pyvex.const.vex_int_class(128).tag is IRConstTag.Ico_U128
    # no such constant in libVEX
    assert type(pyvex.const.vex_int_class(24).tag) is str
