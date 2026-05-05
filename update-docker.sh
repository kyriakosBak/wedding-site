#!/bin/bash
docker build -t ghcr.io/kyriakosbak/wedding-site:latest .
docker push ghcr.io/kyriakosbak/wedding-site:latest
