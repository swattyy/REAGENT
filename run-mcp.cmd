@echo off
set PATH=C:\Program Files\Docker\Docker\resources\bin;%PATH%
cd /d "%~dp0"
docker run --rm -i -v "./test_data:/evidence:ro" -v "./cases:/cases" -v "./logs:/app/logs" -v "./live:/app/live" -e "VOL_PATH=/usr/local/bin/vol" -e "SIFT_WSL_EXEC=false" find-evil-sift
