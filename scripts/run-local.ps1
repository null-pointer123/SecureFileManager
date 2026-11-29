$ErrorActionPreference = "Stop"
docker build -t securefilemanager:local .
if ($LASTEXITCODE -ne 0) { throw "Docker build failed" }
Write-Host "Image built. Start the interactive console app with:"
Write-Host "docker run --rm -it -v securefilemanager-data:/app/data securefilemanager:local"
