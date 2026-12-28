# Versions of the scanners the test suite runs, in one place; sourced by the
# scripts that use them. They are pinned: a tool that reads the source tree
# or talks to the Docker socket runs at a known version and moves forward on
# purpose, like any other dependency. Images are named by tag and digest.
TRIVY_IMAGE=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
GITLEAKS_IMAGE=zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
ZAP_IMAGE=ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
GOSEC_VERSION=v2.31.0
GOVULNCHECK_VERSION=v1.11.0
