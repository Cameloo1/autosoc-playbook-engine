"""
Entry point for running autosoc as a module.

This allows the package to be executed with: python -m autosoc
"""

from autosoc.cli import app

if __name__ == "__main__":
    app()

