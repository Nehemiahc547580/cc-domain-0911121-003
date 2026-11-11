#!/bin/sh
set -eu
python -m compileall -q registry_bridge demo_support
python -m unittest discover -s tests -v
python -m registry_bridge --db :memory: demo --fixture fixtures/demo.json
python demo_support/check.py
