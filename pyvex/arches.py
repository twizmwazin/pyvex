from ._register_info import REGISTER_OFFSETS
from .enums import IREndness, VexArch, VexEndness, default_vex_archinfo
from .native import pvc
from .types import Register


class PyvexArch:
    """
    An architecture definition for use with pyvex - usable version.
    """

    def __init__(
        self,
        name: str,
        bits: int,
        memory_endness: IREndness | str,
        instruction_endness: IREndness | str = IREndness.Iend_BE,
    ):
        self.name = name
        self.bits = bits
        self.memory_endness = IREndness(memory_endness)
        self.instruction_endness = IREndness(instruction_endness)
        self.byte_width = 8
        self.register_list: list[Register] = []
        self.registers: dict[str, tuple[int, int]] = {}
        self.vex_arch = {
            "X86": VexArch.VexArchX86,
            "AMD64": VexArch.VexArchAMD64,
            "ARM": VexArch.VexArchARM,
            "ARM64": VexArch.VexArchARM64,
            "PPC32": VexArch.VexArchPPC32,
            "PPC64": VexArch.VexArchPPC64,
            "S390X": VexArch.VexArchS390X,
            "MIPS32": VexArch.VexArchMIPS32,
            "MIPS64": VexArch.VexArchMIPS64,
            "MIPSN32": VexArch.VexArchMIPS64,
            "RISCV64": VexArch.VexArchRISCV64,
        }[name]
        self.ip_offset = pvc.guest_offsets[
            (
                self.vex_name_small,
                {
                    "X86": "eip",
                    "AMD64": "rip",
                    "ARM": "r15t",
                    "ARM64": "pc",
                    "PPC32": "cia",
                    "PPC64": "cia",
                    "S390X": "ia",
                    "MIPS32": "pc",
                    "MIPS64": "pc",
                    "MIPSN32": "pc",
                    "RISCV64": "pc",
                }[name],
            )
        ]
        self.vex_archinfo = default_vex_archinfo()
        if self.memory_endness == IREndness.Iend_BE:
            self.vex_archinfo["endness"] = VexEndness.VexEndnessBE

    def __repr__(self):
        return f"<PyvexArch {self.name}>"

    @property
    def vex_name_small(self):
        return self.vex_arch[7:].lower()

    def translate_register_name(self, offset, size=None):  # pylint: disable=unused-argument
        for (arch, reg), offset2 in pvc.guest_offsets.items():
            if arch == self.vex_name_small and offset2 == offset:
                return reg
        for (arch, reg), offset2 in REGISTER_OFFSETS.items():
            if arch == self.vex_name_small and offset2 == offset:
                return reg
        return str(offset)

    def get_register_offset(self, name: str) -> int:
        arch_reg_tuple = (self.vex_name_small, name)
        if arch_reg_tuple in pvc.guest_offsets:
            return pvc.guest_offsets[arch_reg_tuple]
        elif arch_reg_tuple in REGISTER_OFFSETS:
            return REGISTER_OFFSETS[arch_reg_tuple]
        else:
            raise KeyError(f"Unknown register {name} for architecture {self.name}")


ARCH_X86 = PyvexArch("X86", 32, IREndness.Iend_LE)
ARCH_AMD64 = PyvexArch("AMD64", 64, IREndness.Iend_LE)
ARCH_ARM_LE = PyvexArch("ARM", 32, IREndness.Iend_LE, instruction_endness=IREndness.Iend_LE)
ARCH_ARM_BE_LE = PyvexArch("ARM", 32, IREndness.Iend_BE, instruction_endness=IREndness.Iend_LE)
ARCH_ARM_BE = PyvexArch("ARM", 32, IREndness.Iend_LE)
ARCH_ARM64_LE = PyvexArch("ARM64", 64, IREndness.Iend_LE, instruction_endness=IREndness.Iend_LE)
ARCH_ARM64_BE = PyvexArch("ARM64", 64, IREndness.Iend_BE)
ARCH_PPC32 = PyvexArch("PPC32", 32, IREndness.Iend_BE)
ARCH_PPC64_BE = PyvexArch("PPC64", 64, IREndness.Iend_BE)
ARCH_PPC64_LE = PyvexArch("PPC64", 64, IREndness.Iend_LE)
ARCH_S390X = PyvexArch("S390X", 64, IREndness.Iend_BE)
ARCH_MIPS32_BE = PyvexArch("MIPS32", 32, IREndness.Iend_BE)
ARCH_MIPS32_LE = PyvexArch("MIPS32", 32, IREndness.Iend_LE)
ARCH_MIPS64_BE = PyvexArch("MIPS64", 64, IREndness.Iend_BE)
ARCH_MIPS64_LE = PyvexArch("MIPS64", 64, IREndness.Iend_LE)
ARCH_MIPSN32_BE = PyvexArch("MIPSN32", 32, IREndness.Iend_BE)
ARCH_MIPSN32_LE = PyvexArch("MIPSN32", 32, IREndness.Iend_LE)
ARCH_RISCV64_LE = PyvexArch("RISCV64", 64, IREndness.Iend_LE, instruction_endness=IREndness.Iend_LE)
