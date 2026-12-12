@echo off
rem PGPony Desktop 4.0.0 (plan section 2): runs the test of the DPAPI key store, which seals the key
rem that protects the key files. It writes only to a temporary folder. Double-click it in Explorer,
rem or run it from any folder. Windows only.
cd /d "%~dp0.."
call gradlew.bat test --tests "com.pgpony.desktop.WindowsDpapiKeyStoreTest" --tests "com.pgpony.desktop.KeyFileWrapTest"
if errorlevel 1 (
  echo.
  echo The test run failed. The test report follows.
  type build\test-results\test\TEST-com.pgpony.desktop.WindowsDpapiKeyStoreTest.xml
) else (
  echo.
  echo The DPAPI tests passed. The result line follows.
  findstr /c:"<testsuite" build\test-results\test\TEST-com.pgpony.desktop.WindowsDpapiKeyStoreTest.xml
)
echo.
pause
