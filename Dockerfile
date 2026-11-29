# Multi-stage build: compile in SDK image, run in smaller runtime image.
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY SecureFileManager/SecureFileManager.csproj SecureFileManager/
RUN dotnet restore SecureFileManager/SecureFileManager.csproj
COPY SecureFileManager/ SecureFileManager/
RUN dotnet publish SecureFileManager/SecureFileManager.csproj -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/runtime:8.0 AS final
WORKDIR /app
ENV DOTNET_EnableDiagnostics=0
COPY --from=build /app/publish .
RUN useradd --create-home --uid 10001 appuser && mkdir -p /app/data && chown -R appuser:appuser /app
USER appuser
ENTRYPOINT ["dotnet", "SecureFileManager.dll"]
