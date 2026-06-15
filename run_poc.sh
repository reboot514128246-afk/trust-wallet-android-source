#!/bin/bash
set -e
echo "Compiling PoC.java..."
javac PoC.java
echo "Running PoC..."
java PoC
