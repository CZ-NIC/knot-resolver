import inspect
import json
from pathlib import Path
from typing import Any, Dict, Type, cast

from knot_resolver.datamodel import KresConfig
from knot_resolver.datamodel.globals import Context, set_global_validation_context
from knot_resolver.datamodel.lua_schema import LuaSchema
from knot_resolver.utils.modeling import BaseSchema
from knot_resolver.utils.modeling.types import (
    get_annotations,
    get_generic_type_argument,
    get_generic_type_arguments,
    get_optional_inner_type,
    is_dict,
    is_list,
    is_optional,
    is_union,
)

set_global_validation_context(Context(Path("."), False))


def test_config_check_str_type():
    # check that there is no 'str' type in datamodel schema (except for LuaSchema
    def _check_str_type(cls: Type[Any], object_path: str = ""):
        if cls == str:
            raise TypeError(f"{object_path}: 'str' type not allowed")
        elif is_optional(cls):
            inner: Type[Any] = get_optional_inner_type(cls)
            _check_str_type(inner, object_path)
        elif is_union(cls):
            variants = get_generic_type_arguments(cls)
            for v in variants:
                _check_str_type(v, object_path)
        elif is_dict(cls):
            key_type, val_type = get_generic_type_arguments(cls)
            _check_str_type(key_type, object_path)
            _check_str_type(val_type, object_path)
        elif is_list(cls):
            inner_type = get_generic_type_argument(cls)
            _check_str_type(inner_type, object_path)

        elif inspect.isclass(cls) and issubclass(cls, BaseSchema):
            annot = get_annotations(cls)
            for name, python_type in annot.items():
                # ignore lua section
                if python_type != LuaSchema:
                    _check_str_type(python_type, f"{object_path}/{name}")

    _check_str_type(KresConfig)


def test_config_defaults():
    config = KresConfig()

    # DNS64 default
    assert config.dns64.enable == False


def test_dnssec_false():
    config = KresConfig({"dnssec": {"enable": False}})

    assert config.dnssec.enable == False


def test_dnssec_default_true():
    config = KresConfig()

    # DNSSEC defaults
    assert config.dnssec.enable == True
    assert config.dnssec.sentinel == True
    assert config.dnssec.signal_query == True
    assert config.dnssec.trust_anchors == None
    assert config.dnssec.trust_anchors_files == None
    assert config.dnssec.negative_trust_anchors == None


def test_dns64_prefix_default():
    config = KresConfig({"dns64": {"enable": True}})

    assert config.dns64.enable == True
    assert str(config.dns64.prefix) == "64:ff9b::/96"


def test_config_json_schema():
    dct = KresConfig.json_schema()

    def recser(obj: Any, path: str = "") -> None:
        if not isinstance(obj, dict):
            return
        else:
            obj = cast(Dict[Any, Any], obj)
            for key in obj:
                recser(obj[key], path=f"{path}/{key}")
            try:
                _ = json.dumps(obj)
            except BaseException as e:
                raise Exception(f"failed to serialize '{path}': {e}") from e

    recser(dct)


def test_workers_auto_max(monkeypatch):
    from knot_resolver.datamodel import config_schema

    monkeypatch.setattr(config_schema, "_cpu_count", lambda: 28)

    # auto is limited by workers-max
    config = KresConfig({"workers": "auto", "workers-auto-max": 8})
    assert int(config.workers) == 8

    # workers-max does not raise the number of workers above the CPU count
    config = KresConfig({"workers": "auto", "workers-auto-max": 64})
    assert int(config.workers) == 28

    # without workers-max, auto uses all CPUs
    config = KresConfig({"workers": "auto"})
    assert int(config.workers) == 28

    # workers-max does not affect an explicitly configured number of workers
    config = KresConfig({"workers": 16, "workers-auto-max": 8})
    assert int(config.workers) == 16
