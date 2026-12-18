param (
    [string] $signingCertName = "globalsign",
    [string] $signingAKV = "https://codesigningkeytos.vault.azure.net/",
    [string] $version = "1.0.0"
)

$ErrorActionPreference = "Stop"

$rids = @("win-x64", "win-arm64")

$akvToken = az account get-access-token --resource https://vault.azure.net --query accessToken -o tsv
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

foreach ($rid in $rids) {
    msbuild .\DotNetCertAuthSample\DotNetCertAuthSample\DotNetCertAuthSample.csproj /restore /t:publish /p:Configuration=Release /p:SelfContained=True /p:RuntimeIdentifier=$rid /p:PublishSingleFile=true /p:TargetFramework=net10.0-windows /p:Version=$version
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    azuresigntool sign --azure-key-vault-url $signingAKV -kvc $signingCertName --azure-key-vault-accesstoken $akvToken -tr http://timestamp.digicert.com .\DotNetCertAuthSample\DotNetCertAuthSample\bin\Release\net10.0-windows\$rid\publish\*.exe
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    # The MSI wraps the signed executable, so it is built after signing and signed itself. It is
    # what Group Policy software installation deploys, instead of every workstation downloading the
    # executable from github.com at boot.
    $publishDir = Resolve-Path ".\DotNetCertAuthSample\DotNetCertAuthSample\bin\Release\net10.0-windows\$rid\publish"
    $msiArch = if ($rid -eq "win-arm64") { "arm64" } else { "x64" }
    $msiPath = Join-Path $publishDir "EZCACertManager.msi"
    # Held in a variable because PowerShell passes "-d ClientExe=(...)" to wix as two arguments,
    # "ClientExe=" and the path, which leaves the source empty and fails the build.
    $clientExePath = Join-Path $publishDir "EZCACertManager.exe"
    # schtasks.exe /XML refuses a UTF-8 task file, and the installer fails when it can't register
    # the task. .gitattributes checks the file out as UTF-16; a checkout that ignored it would
    # build an MSI that never installs.
    $taskXmlPath = Resolve-Path ".\DotNetCertAuthSample\Installer\EnrollmentTask.xml"
    $taskXmlStart = [System.IO.File]::ReadAllBytes($taskXmlPath)[0..1]
    if ($taskXmlStart[0] -ne 0xFF -or $taskXmlStart[1] -ne 0xFE) {
        throw "$taskXmlPath is not UTF-16 LE with a byte order mark, so schtasks.exe would refuse it. Check it out again with a git that honours .gitattributes."
    }
    wix build .\DotNetCertAuthSample\Installer\EZCACertManager.wxs `
        -arch $msiArch `
        -ext WixToolset.Util.wixext `
        -d Version=$version `
        -d ClientExe=$clientExePath `
        -d TaskXml=$taskXmlPath `
        -o $msiPath
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    azuresigntool sign --azure-key-vault-url $signingAKV -kvc $signingCertName --azure-key-vault-accesstoken $akvToken -tr http://timestamp.digicert.com $msiPath
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
