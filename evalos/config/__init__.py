"""Configuration facts: which options a kernel has, how they are set in the
evaluated baseline, and which of them a given source line depends on.

Everything here recognises *file formats* (Kconfig, BSD config(8), the C
preprocessor, Kbuild and CMake lists, Cargo features, CMake option tables,
C default macros) and never an operating system by name. Nothing is built or
executed: the answers are read off the tree and the baseline files.
"""
