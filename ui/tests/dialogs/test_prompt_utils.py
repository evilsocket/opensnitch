import re

import pytest

import opensnitch.proto as proto
proto.import_()

from opensnitch.config import Config
from opensnitch.dialogs.prompt import constants, utils
from tests.dialogs import Connection


@pytest.mark.parametrize("app_prefix", ["Paseo.", "Editor"])
def test_appimage_operator_matches_across_launches(app_prefix):
    con = Connection()
    con.process_path = f"/tmp/.mount_{app_prefix}4ABLUM/app.bin"

    rule_type, operand, pattern = utils.get_combo_operator(constants.FIELD_APPIMAGE, "", con)

    assert rule_type == Config.RULE_TYPE_REGEXP
    assert operand == Config.OPERAND_PROCESS_PATH
    assert re.fullmatch(pattern, con.process_path)
    assert re.fullmatch(pattern, f"/tmp/.mount_{app_prefix}Z87QTH/app.bin")
    assert not re.fullmatch(pattern, "/tmp/.mount_Other.4ABLUM/app.bin")
