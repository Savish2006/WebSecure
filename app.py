"""Vercel WSGI entry point for the WebSecure Flask package."""

if __package__:
    # Standard package import (for example, ``websecure.app``).
    from . import create_app
else:
    # Vercel may load this file as top-level ``app``. Load the surrounding
    # package explicitly so relative imports inside the existing package work.
    import importlib.util
    import sys
    from importlib import import_module
    from pathlib import Path

    _package_dir = Path(__file__).resolve().parent
    _package_parent = _package_dir.parent
    _package_name = _package_dir.name
    _package_init = _package_dir / "__init__.py"

    if _package_name.isidentifier() and (_package_parent / _package_name / "__init__.py").resolve() == _package_init:
        if str(_package_parent) not in sys.path:
            sys.path.insert(0, str(_package_parent))
        create_app = import_module(_package_name).create_app
    else:
        if str(_package_dir) not in sys.path:
            sys.path.insert(0, str(_package_dir))
        _package_name = "_websecure_runtime"
        _package_spec = importlib.util.spec_from_file_location(
            _package_name,
            _package_init,
            submodule_search_locations=[str(_package_dir)],
        )
        if _package_spec is None or _package_spec.loader is None:
            raise ImportError("Could not load the WebSecure Flask package.")
        _package_module = importlib.util.module_from_spec(_package_spec)
        sys.modules[_package_name] = _package_module
        _package_spec.loader.exec_module(_package_module)
        create_app = _package_module.create_app


app = create_app()
