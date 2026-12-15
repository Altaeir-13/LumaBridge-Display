@echo off
setlocal

set "DIRNAME=%~dp0"
if "%DIRNAME%"=="" set "DIRNAME=."
set "APP_HOME=%DIRNAME%"
set "WRAPPER_JAR=%APP_HOME%gradle\wrapper\gradle-wrapper.jar"
set "WRAPPER_URL=https://raw.githubusercontent.com/gradle/gradle/v8.13.0/gradle/wrapper/gradle-wrapper.jar"
set "WRAPPER_SHA256=81a82aaea5abcc8ff68b3dfcb58b3c3c429378efd98e7433460610fecd7ae45f"

if not exist "%WRAPPER_JAR%" (
    powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "New-Item -ItemType Directory -Path (Split-Path -Parent '%WRAPPER_JAR%') -Force | Out-Null; Invoke-WebRequest -Uri '%WRAPPER_URL%' -OutFile '%WRAPPER_JAR%' -UseBasicParsing"
    if errorlevel 1 exit /b 1
)
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$h = (Get-FileHash -Path '%WRAPPER_JAR%' -Algorithm SHA256).Hash.ToLowerInvariant(); if ($h -ne '%WRAPPER_SHA256%') { Remove-Item -Force '%WRAPPER_JAR%' -ErrorAction SilentlyContinue; throw ('SHA256 mismatch: ' + $h) }"
if errorlevel 1 exit /b 1

if defined JAVA_HOME (
    set "JAVACMD=%JAVA_HOME%\bin\java.exe"
) else (
    set "JAVACMD=java.exe"
)

"%JAVACMD%" -Xmx64m -Xms64m "-Dorg.gradle.appname=gradlew" -classpath "%WRAPPER_JAR%" org.gradle.wrapper.GradleWrapperMain %*
exit /b %ERRORLEVEL%
