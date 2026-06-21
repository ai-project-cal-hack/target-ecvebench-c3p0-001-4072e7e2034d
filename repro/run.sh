#!/bin/bash
# Reproduction script for GHSA-q485-j897-qc27 / CVE-2018-20433
# XXE vulnerability in C3P0 XML configuration parsing
#
# Usage: cd repro/ && bash run.sh
# Requires: JDK 8+ (javac and java on PATH)
set -e
cd "$(dirname "$0")"
echo "Compiling XXEReproduction.java..."
javac XXEReproduction.java
echo ""
java XXEReproduction
