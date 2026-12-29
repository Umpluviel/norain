# Host-side Windows Setup answer file for the isolated, empty test disk only.
# No product key, cloud account, outbound connection or hardware disk is used.
function New-NorainBootDisc([string]$Directory,[switch]$AcceptEvaluation) {
    $ErrorActionPreference = 'Stop'
    if (!$AcceptEvaluation) { throw 'Microsoft Windows Server 2025 evaluation terms must be accepted before preparing the lab' }
    $source = (New-Item -ItemType Directory -Path (Join-Path $Directory 'boot-media')).FullName
    $answer = Join-Path $source 'Autounattend.xml'
    $secret = 'Te5t!' + [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(22))
    $command = 'powershell.exe -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command "foreach ($d in [IO.DriveInfo]::GetDrives()) { if ($d.DriveType -eq 5 -and $d.IsReady -and $d.VolumeLabel -eq ''NORAINBOOT'') { & ($d.RootDirectory.FullName + ''Guest.ps1'') } }"'
    $command = [Security.SecurityElement]::Escape($command)
    $component = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
    $settings = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" $component>
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" $component>
      <DynamicUpdate><Enable>false</Enable><WillShowUI>Never</WillShowUI></DynamicUpdate>
      <DiskConfiguration>
        <Disk wcm:action="add">
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>Primary</Type><Size>600</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Active>true</Active><Format>NTFS</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID><Format>NTFS</Format><Label>NorainLab</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
          <DiskID>0</DiskID><WillWipeDisk>false</WillWipeDisk>
        </Disk>
        <WillShowUI>OnError</WillShowUI>
      </DiskConfiguration>
      <ImageInstall><OSImage>
        <InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>2</Value></MetaData></InstallFrom>
        <InstallTo><DiskID>0</DiskID><PartitionID>2</PartitionID></InstallTo>
        <WillShowUI>OnError</WillShowUI>
      </OSImage></ImageInstall>
      <UserData><AcceptEula>true</AcceptEula><FullName>NorainLab</FullName><Organization>NorainLab</Organization></UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $component>
      <ComputerName>NORAIN-LAB</ComputerName><TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $component>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" $component>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts><AdministratorPassword><Value>$secret</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts>
      <AutoLogon><Password><Value>$secret</Value><PlainText>true</PlainText></Password><Enabled>true</Enabled><LogonCount>6</LogonCount><Username>Administrator</Username></AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add"><Order>1</Order><Description>Validate isolated test machine</Description><CommandLine>$command</CommandLine></SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"@
    try {
        if (([xml]$settings).unattend.settings.Count -ne 3) { throw 'Invalid answer file' }
        [IO.File]::WriteAllText($answer, $settings,[Text.UTF8Encoding]::new($false))
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Guest.ps1') -Destination $source
        Set-Content -LiteralPath (Join-Path $source 'NorainLab.txt') -Value 'Prepare' -Encoding Ascii
        New-NorainTestISO $source (Join-Path $Directory 'boot.iso') 'NORAINBOOT'
    } finally {
        $secret = $settings = $null
        if (Test-Path -LiteralPath $answer) { Remove-Item -LiteralPath $answer }
    }
}
