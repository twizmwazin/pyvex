#
# The post-processor base class
#

from pyvex.block import IRSB


class Postprocessor:
    def __init__(self, irsb: IRSB):
        self.irsb = irsb

    def postprocess(self) -> None:
        """
        Modify the irsb

        All of the postprocessors will be used in the order that they are registered
        """
        pass
