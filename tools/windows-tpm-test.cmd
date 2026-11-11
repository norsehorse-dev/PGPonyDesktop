@echo off
rem PGPony Desktop 4.0.0 (plan section 1): runs the test that makes and deletes real keys in this
rem computer's TPM. Double-click it in Explorer, or run it from any folder. Windows only.
cd /d "%~dp0.."
call gradlew.bat test --tests "com.pgpony.desktop.WindowsTpmKeyTest" -DrunTpm=true
if errorlevel 1 (
  echo.
  echo The test run failed. The test report follows.
  type build\test-results\test\TEST-com.pgpony.desktop.WindowsTpmKeyTest.xml
) else (
  echo.
  echo The TPM tests passed.
)
echo.
pause
