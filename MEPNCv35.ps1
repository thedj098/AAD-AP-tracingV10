############################################################################################################
# Microsoft Entra application proxy data collector scripts for troubleshooting
# Supported versions: Windows Server 2012 R2, Windows Server 2016, Windows Server 2019, Windows Server 2022, Windows Server 2022, Windows Server 2025
# version 35.Preview - 07/13/2026
# Written by mudeeb@microsoft.com & arpadg@microsoft.com & chweisse@microsoft.com
# Contributor: mozmaili@microsoft.com
############################################################################################################

Param (
    [Parameter(Mandatory=$false)]
    [string] $Path,
    [switch] $ServiceTraceOn = $false,
    [switch] $Perfmon = $false,
    [switch] $JustOn = $false,
    [switch] $JustOff = $false,
    [switch] $FullSecLog = $false,
    [switch] $GSA = $false,
    [switch] $BPA = $false,
    [switch] $Privacy = $false,
    [switch] $AcceptEula

)
##########################################################################
$testpilot=$false ##bypasses certain execution restrictions; debugging purposes only
$ScriptVersion = "35.0"
#https://learn.microsoft.com/en-us/entra/global-secure-access/reference-version-history
$LatestVersion = "1.5.4892.0"   #MUST NOT BE lower than 1.5.4892.0 

#region Parameters
$isdomainjoined = (Get-WmiObject -Class Win32_ComputerSystem).PartOfDomain
$Global:SessionDebugEnabled = $false
$Global:FormatEnumerationLimit = -1
$OpSysVerBuild = [System.Environment]::OSVersion.Version.Build
$runtime = [System.Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()

Add-Type -AssemblyName System.ServiceProcess
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

$WAPSVC = new-object System.ServiceProcess.ServiceController("WAPCSvc")
If ($WAPSVC.Name -eq "WAPCSvc") {
  $IsServiceInstalled = $True

  switch ($WAPSVC.DisplayName ) {
    'Microsoft AAD Application Proxy Connector' {
      $global:C_InstallDir = "\Microsoft AAD App Proxy Connector\"
      $global:C_InstallDirUpdater = "\Microsoft AAD App Proxy Connector Updater\"
      $global:C_Exe =  "ApplicationProxyConnectorService.exe"
      $global:C_Config =  "ApplicationProxyConnectorService.exe.config"
      $global:C_Updaterconfig =  "ApplicationProxyConnectorUpdaterService.exe.config"
      $global:C_PD = "Microsoft AAD Application Proxy Connector"
      $global:regServ = "Microsoft AAD App Proxy Connector"
    
      $AADAPDebugEvents = "Microsoft-AadApplicationProxy-Connector/Session"
      $AADAPExportEvents = 'Microsoft-AadApplicationProxy-Connector/Session','Microsoft-AadApplicationProxy-Updater/Admin','Microsoft-AadApplicationProxy-Connector/Admin'
    }
    'Microsoft Entra private network connector' {
      $global:C_InstallDir = "\Microsoft Entra private network connector\"
      $global:C_InstallDirUpdater = "\Microsoft Entra private network connector Updater\"
      $global:C_Exe =  "MicrosoftEntraPrivateNetworkConnectorService.exe"
      $global:C_Config =  "MicrosoftEntraPrivateNetworkConnectorService.exe.config"
      $global:C_Updaterconfig =  "MicrosoftEntraPrivateNetworkConnectorUpdaterService.exe.config"
      $global:C_PD = "Microsoft Entra private network connector"
      $global:regServ = "Microsoft Entra private network connector"
     
      $AADAPDebugEvents = "Microsoft-Microsoft Entra private network-Connector/Session"
      $AADAPExportEvents = 'Microsoft-Microsoft Entra private network-Connector/Session','Microsoft-Microsoft Entra private network-Connector/Admin','Microsoft-Microsoft Entra private network-Updater/Admin'
    }
  }
} else {$IsServiceInstalled = $false}

$global:AgentLogFileName = "AzureADApplicationProxyConnectorTrace.log"

#Enum forDotNetReleases
#https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/how-to-determine-which-versions-are-installed#version_table
#https://learn.microsoft.com/de-de/lifecycle/products/microsoft-net-framework -->  supported are currently  4.6.2+
$fxversions = @{
  ".NET Framework 4.5 (all OS)"           = 378389
  ".NET Framework 4.5.1 (2012R2)"         = 378675
  ".NET Framework 4.5.1 (Windows other)"  = 378758
  ".NET Framework 4.5.2 (all OS)"         = 379893
  ".NET Framework 4.6 (Win 10)"           = 393295
  ".NET Framework 4.6	(other OS)"         = 393297
  ".NET Framework 4.6.1 (Win 10 1511)"    = 394254
  ".NET Framework 4.6.1 (all OS)"         = 394271
  ".NET Framework 4.6.2 (RS1/2016)"       = 394802
  ".NET Framework 4.6.2 (all OS)"         = 394806
  ".NET Framework 4.7 (Win 10 1703/RS2)"  = 460798
  ".NET Framework 4.7 (all OS)"           = 460805
  ".NET Framework 4.7.1 (Win 10 1709/RS3)"= 461308
  ".NET Framework 4.7.1 (all OS)"         = 461310
  ".NET Framework 4.7.2 (Win10 1803)"     = 461808
  ".NET Framework 4.7.2 (all OS)"         = 461814
  ".NET Framework 4.8 (Win 10 19H1/19H2)" = 528040
  ".NET Framework 4.8 (Win 10 20H1-22H2)" = 528372
  ".NET Framework 4.8 (Win 11/Server2022)"  = 528449
  ".NET Framework 4.8 (other OS)"         = 528049
  ".NET Framework 4.8 (Win 11/2025)"      = 533509
  ".NET Framework 4.8.1 (Win11/2022)"     = 533320
  ".NET Framework 4.8.1 (other OS) "      = 533325
}

#https://learn.microsoft.com/de-de/windows/release-health/windows-server-release-info
$OSVerToString = @{ 
9200 = "Windows Server 2012"
9600 = "Windows Server 2012 R2"
14393 = "Windows Server 2016"
17763 = "Windows Server 2019"
20348 = "Windows Server 2022"
26100 = "Windows Server 2025"
}
# referencesMessages are managed here and are then called by providing the identifier  
# eg:  write-host  $referenceMessages['MEAP1000']
# this makes it easier to maintain those messages and not needing to search the lines in the script
# we can also use parameterized messages eg:
#     Parameterizedmessage        = "This is a parameterized message with a value of {0}."
#
#     Called via:   [string]::format($Messages['Parammessage'] , "HelloWorld")
#
#     Output: This is a parameterized message with a value of HelloWorld.
# declare value ranges for different types of messages (can be extended if needed)
# use MEAP ranges 1000-1999  for links to Entra documentation
# use MEAP ranges 2000-2999  for parameterized messages
$referenceMessages = @{
  MEAP1000 = "How to configure private network connectors for Microsoft Entra Private Access and Microsoft Entra application proxy`nhttps://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-connectors#windows-server`r`n"
  MEAP1001 = "Certificates and trust in Windows`nhttps://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-trust`r`n"
  MEAP1002 = "Verify machine and backend component certificate support`nhttps://learn.microsoft.com/en-us/entra/global-secure-access/troubleshoot-connectors#verify-machine-and-backend-component-certificate-support`r`n"
  MEAP1003 = "How to fix the connector authentication?`nhttps://learn.microsoft.com/en-us/entra/global-secure-access/concept-connectors#connector-authentication`r`n"
  MEAP1004 = "Windows Server 2012 and 2012 R2 reaching end of support`nhttps://learn.microsoft.com/en-us/lifecycle/announcements/windows-server-2012-r2-end-of-support"
  MEAP1005 = "What is BranchCache`nhttps://learn.microsoft.com/en-us/windows-server/networking/branchcache/branchcache#bkmk_what"
  MEAP1006 = "Azure TLS certificate changes`nhttps://learn.microsoft.com/en-us/azure/security/fundamentals/tls-certificate-changes#what-changed`r`n"
  MEAP1007 = "Microsoft Entra application proxy: Version release history`nhttps://learn.microsoft.com/en-us/entra/identity/app-proxy/application-proxy-release-version-history"
  MEAP1008 = "Why is my connector still using an older version and not auto-upgraded to latest version?`nhttps://learn.microsoft.com/en-us/entra/identity/app-proxy/application-proxy-faq#why-is-my-connector-still-using-an-older-version-and-not-auto-upgraded-to-latest-version-"
  MEAP1009 = "Hardware requirements for Windows Server`nhttps://learn.microsoft.com/en-us/windows-server/get-started/hardware-requirements?tabs=cpu&pivots=windows-server-2022`r`n"
  MEAP1010 = "`nSecure Connectors-Specifications and sizing requirements`nhttps://learn.microsoft.com/en-us/entra/global-secure-access/concept-connectors#specifications-and-sizing-requirements"
  MEAP1011 = "Kerberos Constrained Delegation for single sign-on (SSO) to your apps with application proxy`nhttps://learn.microsoft.com/en-us/entra/identity/app-proxy/how-to-configure-sso-with-kcd`r`n"
  MEAP1012 = "`nComputer Naming`nhttps://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/computer-naming`n"
  MEAP1013 = "`nDisjoint Namespace`nhttps://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/disjoint-namespace"
  MEAP1500 = "We recommend upgrading to Windows Server 2022 or newer to take advantage of TLS 1.3, enhancing es security while delivering faster, more reliable network performance."
  MEAP1501 = "TLS 1.3 introduces significant improvements compared to TLS 1.2. It eliminates vulnerable optional components from the protocol,`r`nincorporates stronger ciphers necessary for perfect forward secrecy (PFS), and shorten the handshake process."
  MEAP1502 = "Moreover, transitioning to TLS 1.3 is relatively straightforward. Existing keys used for TLS 1.2 can be reused.`r`nWhen both clients and servers support TLS 1.3, they will automatically negotiate a TLS 1.3 handshake.`r`nMost modern browsers default to TLS 1.3 in their latest versions." 
}

# AppProxyTrace integration 
$AppProxyTraceOn = 'logman create trace "AppProxytrc" -ow -o .\AppProxylog.etl -p {66C13383-C691-4CF7-B404-7E172E2DC0C2} 0xffffffffffffffff 0xff -nb 16 16 -bs 1024 -mode Circular -f bincirc -max 4096 -ets ',`
'logman update trace "AppProxytrc" -p {7B879E0C-83A7-4DCA-8492-063A257D4288} 0xffffffffffffffff 0xff -ets',`
'logman update trace "AppProxytrc" -p {DBD9121B-9FC9-4725-B35D-EC411FC28196} 0xffffffffffffffff 0xff -ets',`
'logman update trace "AppProxytrc" -p {2C7484EA-F1AC-4A4F-8FF0-39222A187F0D} 0xffffffffffffffff 0xff -ets',`
'logman update trace "AppProxytrc" -p {6519B1CA-2DD1-45D8-A53A-34D03B24EF58} 0xffffffffffffffff 0xff -ets'
$AppProxyTraceOff = "logman -stop AppProxytrc -ets" 

# Event logs
$ServicesDebugEvents = @("Microsoft-Windows-CAPI2/Operational")
$ServicesExportEvents = 'System','Application','Security','Microsoft-Windows-CAPI2/Operational'

if ($isdomainjoined -eq $True) {    
   #Definition Netlogon Debug Logging
   $setDBFlag = 'DBFlag'
   $setvaltype = [Microsoft.Win32.RegistryValueKind]::String
   $setvalue = "0x2fffffff"

   # Netlogon increase size to 100MB = 102400000Bytes = 0x61A8000)
   $setNLMaxLogSize = 'MaximumLogFileSize'
   $setvaltype2 = [Microsoft.Win32.RegistryValueKind]::DWord
   $setvalue2 = 0x061A8000

   # Store the original values to revert the config after collection
   $orgdbflag = (get-itemproperty -PATH "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters").$setDBFlag
   $orgNLMaxLogSize = (get-itemproperty -PATH "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters").$setNLMaxLogSize 
}
  
#Collection for Additional Files     
$LogmanOn = 'logman.exe create trace "schannel" -ow -o .\%COMPUTERNAME%-schannel.etl -p {37D2C3CD-C5D4-4587-8531-4696C44244C8} 0xffffffffffffffff 0xff -nb 16 16 -bs 1024 -mode Circular -f bincirc -max 2048 -ets',`
'netsh trace start scenario=internetClient capture=yes report=disabled overwrite=yes maxsize=800 tracefile=.\%COMPUTERNAME%-HTTP-network.etl'

$LogmanOff = 'logman stop "schannel" -ets',`
'netsh trace stop'

[array]$others = 'netstat -naob > %COMPUTERNAME%-netstat-nao-BEFORE.txt'
  
$Filescollector = 'ipconfig /all > %COMPUTERNAME%-ipconfig-all-AFTER.txt',`
'netstat -naob > %COMPUTERNAME%-netstat-nao-AFTER.txt',`
'copy %WINDIR%\system32\drivers\etc\hosts %COMPUTERNAME%-hosts.txt',`
'copy %SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config %COMPUTERNAME%-machine.config.txt',`
'set > %COMPUTERNAME%-environment-variables-AFTER.txt',`
'route print > %COMPUTERNAME%-route-print-AFTER.txt',`
'sc query  > %COMPUTERNAME%-services-config-AFTER.txt',`
'tasklist > %COMPUTERNAME%-tasklist-AFTER.txt',`
'if defined USERDNSDOMAIN (nslookup %USERDNSDOMAIN% > %COMPUTERNAME%-nslookup-USERDNSDOMAIN-AFTER.txt)',`
'certutil -v -store my > %COMPUTERNAME%-certutil-v-store-my.txt',`
'certutil -v -store ca > %COMPUTERNAME%-certutil-v-store-ca.txt',`
'certutil -v -store root > %COMPUTERNAME%-certutil-v-store-root.txt',`
'certutil -urlcache * > %COMPUTERNAME%-certutil-urlcache.txt',`
'netsh int ipv4 show dynamicport tcp > %COMPUTERNAME%-netsh-int-ipv4-show-dynamicport-tcp.txt',`
'netsh int ipv4 show dynamicport udp > %COMPUTERNAME%-netsh-int-ipv4-show-dynamicport-udp.txt',`
'netsh int ipv6 show dynamicport tcp > %COMPUTERNAME%-netsh-int-ipv6-show-dynamicport-tcp.txt',`
'netsh int ipv6 show dynamicport udp > %COMPUTERNAME%-netsh-int-ipv6-show-dynamicport-udp.txt',`
'netsh winhttp show proxy > %COMPUTERNAME%-winhttp-proxy.txt',`
'netsh http show ssl > %COMPUTERNAME%-http-Binding.txt',` # SSL Binding 
'systeminfo > %COMPUTERNAME%-sysinfo.txt',`
'GPResult /f /h %COMPUTERNAME%-GPReport.html',`
'regedit /e %COMPUTERNAME%-reg-RPC-ports-and-general-config.txt HKEY_LOCAL_MACHINE\Software\Microsoft\Rpc',`
'regedit /e %COMPUTERNAME%-reg-NETLOGON-port-and-other-params.txt HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\parameters',`
'regedit /e %COMPUTERNAME%-reg-cipher-Suit.txt HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002',`
'reg EXPORT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp" %COMPUTERNAME%-WinHTTPRegistry.txt',`
'regedit /e %COMPUTERNAME%-reg-schannel.txt HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\SCHANNEL'

#replace set with  get-childitem env:*   to get all environment variables
#certutil commands seem to be redundant if we already use get-childitem Cert:\

if ($regServ -eq "Microsoft Entra private network connector") {
    $Filescollector+=  'reg EXPORT "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Microsoft Entra private network connector" %COMPUTERNAME%-reg-AADConServConfig.txt',`
    'reg EXPORT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Microsoft Entra private network connector Updater" %COMPUTERNAME%-reg-AADUpConfig.txt',`
    'reg EXPORT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Microsoft Entra private network connector" %COMPUTERNAME%-reg-AADConfig.txt'
}
else {
    $Filescollector+=  'reg EXPORT "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Microsoft AAD App Proxy Connector" %COMPUTERNAME%-reg-AADConServConfig.txt',`
    'reg EXPORT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Microsoft AAD App Proxy Connector Updater" %COMPUTERNAME%-reg-AADUpConfig.txt',`
    'reg EXPORT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Microsoft AAD App Proxy Connector" %COMPUTERNAME%-reg-AADConfig.txt'
}

if ($isdomainjoined -eq $True) {    
    $LogmanOn+= ' ,logman create trace "dcloc" -ow -o .\%COMPUTERNAME%-dcloc_krb.etl -p "Microsoft-Windows-DCLocator" 0xffffffffffffffff 0xff -nb 16 16 -bs 1024 -mode Circular -f bincirc -max 2048 -ets',`
    'logman update trace "dcloc" -p {6B510852-3583-4E2D-AFFE-A67F9F223438} 0xffffffffffffffff 0xff -ets',`
    'logman update trace "dcloc" -p {5BBB6C18-AA45-49B1-A15F-085F7ED0AA90} 0xffffffffffffffff 0xff -ets'
   
    $LogmanOff+= ', logman stop "dcloc" -ets'

    $others+= 'nltest /dsgetdc:%USERDNSDOMAIN% > %COMPUTERNAME%-nltest-dsgetdc-USERDNSDOMAIN-BEFORE.txt'
   
    $Filescollector+= ', nltest /dsgetdc:%USERDNSDOMAIN% > %COMPUTERNAME%-nltest-dsgetdc-USERDNSDOMAIN-AFTER.txt',`
    'copy /y %windir%\debug\netlogon.* %Computername%-netlogon.* '
}

if ($GSA -eq $True) {
  $LogmanOn = 'netsh trace start capture=yes scenario=NetConnection report=disabled overwrite=yes maxsize=800 tracefile=.\%COMPUTERNAME%-HTTP-network.etl'

  $LogmanOff = 'netsh trace stop'
 }
#endregion
##########################################################################
#region Functions
#Native API Helperfunctions

# Resolve the assemblies required by the inline C# below.
# On Windows PowerShell 5.1 (.NET Framework) the types live in the framework runtime dir.
# On PowerShell 7+ (.NET Core/5+) the same types are split across separate assemblies,
# so we resolve them dynamically from the currently loaded runtime assemblies.
if ($PSVersionTable.PSEdition -eq 'Core') {
  $NativeRefAssemblies = @(
    [System.Net.Http.HttpClient].Assembly.Location
    [System.Net.Security.SslPolicyErrors].Assembly.Location
    [System.Net.Security.SslStream].Assembly.Location
    [System.Security.Cryptography.X509Certificates.X509Certificate2].Assembly.Location
    [System.Runtime.InteropServices.Marshal].Assembly.Location
    [System.Uri].Assembly.Location
    [System.Object].Assembly.Location
    [System.Reflection.Assembly]::Load('netstandard').Location
  ) | Sort-Object -Unique
}
else {
  $NativeRefAssemblies = @(
    "$runtime\System.Net.Http.dll",
    "$runtime\System.Net.Security.dll"
  )
}

$NativeTypeDef = @"
 using System;
 using System.Net.Http;
 using System.Net.Security;
 using System.Security.Cryptography;
 using System.Security.Cryptography.X509Certificates;
 using System.Text;
 using System.Runtime.InteropServices;

 public enum AccessType
  {
      DefaultProxy = 0,
      NoProxy = 1,
      NamedProxy = 3,
      AutomaticProxy = 4
  }

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct WINHTTP_PROXY_INFO

  {
      public AccessType AccessType;
      public string Proxy;
      public string Bypass;
  }

  public class WinHttp
  {
      [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
      public static extern bool WinHttpGetDefaultProxyConfiguration(ref WINHTTP_PROXY_INFO config);
  }

  public class ServiceConfigHelper
  {
  
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    public struct QUERY_SERVICE_CONFIG
    {
        public int dwServiceType;
        public int dwStartType;
        public int dwErrorControl;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string lpBinaryPathName;
        public int dwTagId;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string lpLoadOrderGroup;
        public int dwDependencies;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string lpServiceStartName; // This is the service account name
        public IntPtr lpDisplayName;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr OpenSCManager(string lpMachineName, string lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern bool QueryServiceConfig(IntPtr hService, IntPtr lpServiceConfig, int cbBufSize, out int pcbBytesNeeded);

    const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
    const uint SERVICE_QUERY_CONFIG = 0x0001;

    // Method to get the service account name
    public static string GetServiceAccount(string serviceName)
    {
      IntPtr scmHandle = OpenSCManager(null, null, SC_MANAGER_ALL_ACCESS);
      if (scmHandle == IntPtr.Zero)
      {
          return "OpenSCManager_failed";
      }

      IntPtr serviceHandle = OpenService(scmHandle, serviceName, SERVICE_QUERY_CONFIG);
      if (serviceHandle == IntPtr.Zero)
      {
          CloseServiceHandle(scmHandle);
              return "OpenService_failed";
      }

      int bytesNeeded = 0;
      QueryServiceConfig(serviceHandle, IntPtr.Zero, 0, out bytesNeeded); // Find out how much memory is needed

      IntPtr queryConfigBuffer = Marshal.AllocHGlobal(bytesNeeded);
      bool success = QueryServiceConfig(serviceHandle, queryConfigBuffer, bytesNeeded, out bytesNeeded);
      if (!success)
      {
          Marshal.FreeHGlobal(queryConfigBuffer);
          CloseServiceHandle(serviceHandle);
          CloseServiceHandle(scmHandle);
          return "QueryServiceConfig_failed";
      }

      QUERY_SERVICE_CONFIG qsc = (QUERY_SERVICE_CONFIG)Marshal.PtrToStructure(queryConfigBuffer, typeof(QUERY_SERVICE_CONFIG));
      string serviceAccount = qsc.lpServiceStartName;

      Marshal.FreeHGlobal(queryConfigBuffer);
      CloseServiceHandle(serviceHandle);
      CloseServiceHandle(scmHandle);

      return serviceAccount;
    }
  }

  public static class CertValidationCallback {
    public static X509Certificate2 LastCertificate { get; private set; }
    public static SslPolicyErrors LastErrors { get; private set; }

    public static void Reset() {
         LastCertificate = null;
         LastErrors = SslPolicyErrors.None;
      }

    private static X509Certificate2 CloneCert(X509Certificate cert) {
        if (cert == null) return null;
        try {
          var c2 = cert as X509Certificate2;
          if (c2 != null) {
                return new X509Certificate2(c2.Export(X509ContentType.Cert));
          }
          return new X509Certificate2(cert.Export(X509ContentType.Cert));
        }
        catch{
          try { return cert as X509Certificate2 ?? new X509Certificate2(cert); }
          catch { return null; }
        }
    }

    public static Func<HttpRequestMessage, X509Certificate2, X509Chain, SslPolicyErrors, bool> GetServerCertificateValidationCallback() {
        return (sender, cert, chain, errors) => {
          LastCertificate = CloneCert(cert);
          LastErrors = errors;
          return true;
        };
    }

    public static RemoteCertificateValidationCallback GetServicePointManagerCallback() {
      return (sender, cert, chain, errors) => {
        var cert2 = CloneCert(cert);
        LastCertificate = cert2;
        LastErrors = errors;
        return true;
      };
    }
  }
"@

# On PowerShell 7+ (.NET 9+) the X509Certificate2(byte[]) constructor is obsolete (SYSLIB0057).
# Prepend a pragma to suppress it there only. Windows PowerShell 5.1's compiler is left
# untouched (its legacy compiler does not recognize named diagnostic IDs).
if ($PSVersionTable.PSEdition -eq 'Core') {
  $NativeTypeDef = "#pragma warning disable SYSLIB0057`r`n" + $NativeTypeDef
}

Add-Type -TypeDefinition $NativeTypeDef -ReferencedAssemblies $NativeRefAssemblies

function get-ConnectorCertificate {
  $NetSrcProfile= "$($env:SystemRoot)\ServiceProfiles\NetworkService\AppData\Roaming\Microsoft\SystemCertificates\My\Certificates\"
  $trustsettings= "C:\ProgramData\Microsoft\$($C_PD)\Config\TrustSettings.xml"

  if ([System.IO.File]::Exists($trustsettings)) {
     
     #try to load the XML, bail if not valid XML   
    try {
      [xml]$trst=[xml](Get-Content $trustsettings)
      $trustsettingcert = $trst.SelectSingleNode("//CloudProxyTrust/Thumbprint").InnerText
      $trustcertlocation = $trst.SelectSingleNode("//CloudProxyTrust/IsInUserStore").InnerText
    } catch { 
      throw (new-object System.Xml.XmlException ([string]::Format("An error occured reading the TrustSettings file: $($trustsettings)")), $_.exception)
    }
     #verify if a location and thumbprint was read from XML, bail out if not
    if ($null -eq $trustcertlocation) { throw (new-object System.Xml.XmlException ("Certificate store location in Trustsettings not found or empty")) }
    if (!($trustsettingcert)) { throw (new-object System.Xml.XmlException ("Certificate Thumbprint in Trustsettings not found or empty")) }
     # we made it here, so lets try to find the cert
    switch ($trustcertlocation) {
     'false' { 
        Try {
          $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('my',[System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
          $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
          $certificate = $store.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$trustsettingcert, $false)[0] -as [System.Security.Cryptography.X509Certificates.X509Certificate2]
          $store.Close()
        } catch {
          throw ( new-object System.Exception ("An error occured calling Certificates.Find"), $_.exception )
        }

        if ($null -eq $certificate) {
          throw (new-object System.Exception ([String]::Format("Certificate with thumbprint: $($trustsettingcert) not found in LocalMachine store")) ) 
        }
      }
  
     'true' { 
        $certKeys = $NetSrcProfile + $trustsettingcert
      
        try{
          $binaryData = [System.IO.File]::ReadAllBytes($certKeys)
          $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
          $certificate.Import($binaryData)
        } catch {  } #we skip catch here and raise a custom exception in the next step
          
        if ($null -eq $certificate.Thumbprint) { 
          throw ( new-object System.IO.FileNotFoundException ([String]::format("Certificate with thumbprint '{0}' not found in UserStore.",$trustsettingcert)) )
        }
      }
    }

  } else { 
    throw ( new-object System.IO.FileNotFoundException ([String]::Format("Trustsettings file {0} not found.",$trustsettings)) )
  } 
  
  return [PSCustomObject]@{
    Certificate        = $certificate
    TrustCertLocation  = [bool]$trustcertlocation
  }
}

function get-ConnectorID{
  param(
    [Parameter(Mandatory=$true)]
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$ConnectorCertificate
  )
  $OID_CONN_ID="1.3.6.1.4.1.311.82.1"
  if (!$null -eq $ConnectorCertificate){
      foreach($ext in $ConnectorCertificate.Extensions) { 
          if ($ext.Oid.Value -eq $OID_CONN_ID) { 
              $oidvalue= $ext.RawData
          }
      } 

    if ($oidvalue.Length -eq 16){    
      $orderedBytes = @(
      $oidvalue[3], $oidvalue[2], $oidvalue[1], $oidvalue[0], # First 4 bytes
      $oidvalue[5], $oidvalue[4], # Next 2 bytes
      $oidvalue[7], $oidvalue[6], # Next 2 bytes
      $oidvalue[8], $oidvalue[9], # Next 2 bytes
      $oidvalue[10], $oidvalue[11], $oidvalue[12], $oidvalue[13], $oidvalue[14], $oidvalue[15] # Last 6 bytes
      )

      # Convert to a GUID string
      $gString = -join ($orderedBytes | ForEach-Object { $_.ToString("X2") })
      # Create a Guid object from the string
    }
  
    [Guid]$guid= [System.Guid]::Empty
    if ([System.Guid]::TryParse($gString,[ref]$guid)) {
      return $guid.ToString()
    }
  }
}

function Test-ConnectorVersion {
  $VersionCheckResult = 1; # 0 = success, 1 = error, 2 = warning
  $FileVersionCheck = Join-Path -Path $env:ProgramFiles -ChildPath $C_InstallDir$C_Exe

  if ([System.IO.Path]::GetExtension($FileVersionCheck) -eq '.exe'){
    try { 
      $FileVersion =[System.Diagnostics.FileVersionInfo]::GetVersionInfo($FileVersionCheck).FileVersion
   
      If ($FileVersion -lt $LatestVersion) {
        Write-Log "Warning: An older version of the connector was detected ($FileVersion). It is recommended to upgrade the connector to version $LatestVersion.`n" -ForegroundColor Yellow
        Write-Log ([String]::Format("`r`nReferences:`r`n{0}`r`n`n{1}",
                                    $($referenceMessages['MEAP1007']),
                                    $($referenceMessages['MEAP1008'])
                                  )
                  ) -ForegroundColor Cyan
        $VersionCheckResult = 2;
      } elseif ($FileVersion -gt $LatestVersion) {
        Write-Log "Warning: The connector version ($FileVersion) detected seems to be higher than expected ($LatestVersion). You may be running an outdated version of the script.`n" -ForegroundColor Yellow
        Write-Log ([String]::Format("`r`nReferences:`r`n{0}",
                                    $($referenceMessages['MEAP1007'])
                                  )
                  ) -ForegroundColor Cyan
        $VersionCheckResult = 2;
      }
      else {
        Write-Log "The connector version $FileVersion was detected. Passed." -ForegroundColor Green
        $VersionCheckResult = 0;
      }   
    }
    catch {
     Write-Log "Failed to get the file version for $FileVersionCheck.`nError: "$_.FullyQualifiedErrorId
    }
  }
  else { ##we shouldnt really get here unless the Connector is not installed in the expected location....
    Write-Log "Error: An invalid Path to the Proxy Connector executable was provided." -ForegroundColor Red
  }
  return $VersionCheckResult
}

function Test-ServiceAccounthelper {
  param (
      [string]$serviceName,
      [string]$expectedAccount
  )

  # Get the current service account.
  $currentAccount = [ServiceConfigHelper]::GetServiceAccount($serviceName)
  # Compare expected vs queried ignoring case sensitivity. Only do this if GetServiceAccount didnt failed. 
  if (!($currentAccount.IndexOf('_failed') -eq -1)){
    throw (new-object System.Exception $currentAccount)
  }
    
  $ismatch = [string]::Compare($expectedAccount, $currentAccount, $true) -eq 0  

  # next Try to translate the account name to language localized strings
  # special account names "LocalSystem, LocalService and NetworkService are skipped as they do not resolve on Lookup APIs
  # https://learn.microsoft.com/en-us/windows/win32/services/service-user-accounts 
  $SCMspecialAccounts = @("LocalSystem","LocalService","NetworkService")

  if (!$currentAccount -contains $SCMspecialAccounts){
    try{
    $ntAccount = New-Object System.Security.Principal.NTAccount($currentAccount)
    $localizedExpectedAccount = ($ntAccount.Translate([System.Security.Principal.SecurityIdentifier])).Translate([System.Security.Principal.NTAccount]).Value
    }catch{ }
  }
  else { $localizedExpectedAccount = $currentAccount }
  
  return [PSCustomObject]@{
    IsMatch = $isMatch
    LocalizedAccountName = $localizedExpectedAccount
  }
}
#List of services to enumerate and their expected ServiceAccounts. Expand the list if needed
$expectedAccounts = @{
  "WAPCSvc"       = "NT Authority\NetworkService"
  "WAPCUpdaterSvc" = "NT Authority\System"
}

function Test-ServiceAccount {
  [bool]$ServiceAccountHasErrors = $false ; # 0=false, 1= true
  foreach ($service in $expectedAccounts.Keys) {
    #tests if service exists, else ServiceController returns an empty object
    $svcctrl=new-object System.ServiceProcess.ServiceController($service)
    #if servicecontroller failed to enumerate the service we exit this check instantly, otherwise enumerate the Service Account used by the service
    if (![string]::IsNullOrEmpty($svcctrl.Name)) {
      $expectedAccount = $expectedAccounts[$svcctrl.Name]
      try {
      $lookupresult = Test-ServiceAccounthelper -serviceName $svcctrl.Name -expectedAccount $expectedAccount
      } catch { #we ideally shouldnt get to this point unless we dont have adequate privileges or an issue occurs with the API calls
      Write-Log ([String]::Format("GetServiceAccount for {0} failed with error '{1}'. Failed.",$svcctrl.Name, $_.FullyQualifiedErrorId) ) -ForegroundColor Red
      $ServiceAccountHasErrors=$true
      continue;
      }
      # Output the result
      if ($lookupresult.IsMatch) {
        Write-Log ([String]::Format("'{0}' is running in the correct service account '{1}'. Passed.", $svcctrl.DisplayName, $lookupresult.LocalizedAccountName)) -ForegroundColor Green
      } else {
        Write-Log ([String]::Format("'{0}' is not running under the correct service account. Failed.`r`n`tCurrent Account : '{1}'`r`n`tExpected Account: '{2}' ", $svcctrl.DisplayName, $lookupresult.LocalizedAccountName, $expectedAccount)) -ForegroundColor Red
        $ServiceAccountHasErrors=$true
      }
    } else {
      Write-Log ([String]::Format("ServiceController failed to lookup the '{0}'. Failed.",$service)) -ForegroundColor Red
      $ServiceAccountHasErrors=$true
    }
  }
  return ($ServiceAccountHasErrors.GetHashCode() )
}

function Test-OSVersionSupport {
    [int]$OSCheckResult = 1 # 0 = success, 1 = error, 2 = warning

    If ($OpSysVerBuild -eq 9200 -or $OpSysVerBuild -eq 9600) {
    Write-Log "$($OSVerToString[$OpSysVerBuild]) is not supported for Global Secure Access - Private Access at all! For application proxy, please consider the statement below." -ForegroundColor Red
    Write-Log "$($OSVerToString[$OpSysVerBuild]) has reached end of support and no technical support will be available if you don't have Extended Security Updates (ESUs) package. For more information, please see the referrenced article below." -ForegroundColor Red

    Write-Log "`nReference:`n$($referenceMessages['MEAP1004'])" -ForegroundColor Red
    Write-Log ([String]::Format("`r`n{0}{1}`r`n`n{2}",
                                  $($referenceMessages['MEAP1500']),
                                  $($referenceMessages['MEAP1501']),
                                  $($referenceMessages['MEAP1502'])
                                )
              ) -ForegroundColor Cyan
    #EndOfLife OS is treated as error
    $OSCheckResult=1
  }
  ElseIf ($OpSysVerBuild -eq 14393)  {
    Write-Log "$($OSVerToString[$OpSysVerBuild]) is a supported operating system. Yet we would recommend upgrading to $($OSVerToString[20348]) or higher " -ForegroundColor Yellow
    Write-Log ([String]::Format("`r`n{0}{1}`r`n`n{2}",
                                  $($referenceMessages['MEAP1500']),
                                  $($referenceMessages['MEAP1501']),
                                  $($referenceMessages['MEAP1502'])
                                )
              ) -ForegroundColor Cyan
    Write-Log "`nPlease don't forget to keep the operating system up-to-date!" -ForegroundColor Cyan
    #server2016 is in extended support only, we treat this as warning and recommend to upgrade
    $OSCheckResult=2
  }
  ElseIf ($OpSysVerBuild -eq 17763)  {
    Write-Log "$($OSVerToString[$OpSysVerBuild]) is a supported operating system." -ForegroundColor Green
    Write-Log ([String]::Format("`r`n{0}{1}`r`n`n{2}",
                                $($referenceMessages['MEAP1500']),
                                $($referenceMessages['MEAP1501']),
                                $($referenceMessages['MEAP1502'])
                               )
              ) -ForegroundColor Cyan
    Write-Log "`r`nPlease don't forget to keep the operating system up-to-date!" -ForegroundColor Cyan
    $OSCheckResult=0
  }
  ElseIf ($OpSysVerBuild -eq 20348 -or $OpSysVerBuild -eq 26100)  {
    Write-Log "$($OSVerToString[$OpSysVerBuild]) is installed. This is the best choice." -ForegroundColor Green
    Write-Log "`r`nTLS 1.3 is only supported on this server operating system and beyond. It gives more security and better network performance.`n" -ForegroundColor Cyan
    Write-Log ([String]::Format("{0}`r`n{1}",
                                $($referenceMessages['MEAP1501']), 
                                $($referenceMessages['MEAP1502'])
                                )
              ) -ForegroundColor Cyan
    Write-Log "`nPlease don't forget to keep the operating system up-to-date!" -ForegroundColor Cyan
    $OSCheckResult=0
  }
  Else {
    Write-Log "It seems this is a client or an outdated operating system." -ForegroundColor Red
    Write-Log "Client operating systems (Windows 10, Windows 11 etc) are not supported. If this is a server operating system, please install all the available updates on it." -ForegroundColor Red
    Write-Log ([String]::Format("{0}`r`n{1}`r`n{2}",
                                  $($referenceMessages['MEAP1500']),
                                  $($referenceMessages['MEAP1501']),
                                  $($referenceMessages['MEAP1502'])
                                )
              ) -ForegroundColor Cyan
    #unsupported OS is treated as error          
    $OSCheckResult=1
  }
  return $OSCheckResult
}

Function Test-HardwareSupport () {
    [int]$HardwareCheckResult = 1 # 0 = success, 1 = error, 2 = warning
    
    $computerSystem = Get-WmiObject -class win32_computersystem;
    # since we may be on virtualized platform try to get the memory from Hyper-V integration service first this is more accurate in VM scenarios where dynamic memory is used
    try {
            $totalMemoryInMb = (Get-WmiObject -class "Win32_PerfRawData_Counters_HyperVDynamicMemoryIntegrationService" -ErrorAction Stop | Select-Object -ExpandProperty MaximumMemoryMBytes)
        } 
    catch {
            # in case Win32_PerfRawData_Counters_HyperVDynamicMemoryIntegrationService is not existing and/or the query fails 
            # we will explicitly setting it to empty and try to query the physical memory
            $totalMemoryInMb = ""
        }

    if([string]::IsNullOrEmpty($totalMemoryInMb)) {
            $totalMemory = ($computerSystem | Measure-Object -Property TotalPhysicalMemory -Sum | Select-Object -ExpandProperty Sum)
            $totalMemoryInMb = [Math]::Round($totalMemory / 1Mb)
        }

    $processor = Get-WmiObject -class win32_processor
    # Check the number of processors/cores
    
    if ($processor.NumberOfLogicalProcessors -lt 2) {
        Write-Log "Error      : The system has less than the recommended minimum of 2 CPU cores. Current #CPU cores: $($processor.NumberOfLogicalProcessors)." -ForegroundColor Red
        $HardwareCheckResult = 1
      } elseif ($processor.NumberOfLogicalProcessors -lt 4)  {
        Write-Log "Warning    : The system meets the minimum CPU core requirement of 2 cores but has less than the recommended 4 CPU cores. Current #CPU cores: $($processor.NumberOfLogicalProcessors).`r`nFor better performance, consider using a system with at least 4 CPU cores." -ForegroundColor Yellow
        $HardwareCheckResult = 2
      } else {
        Write-Log "Information: The system meets the recommended CPU core requirement of 4 cores. Current #CPU cores: $($processor.NumberOfLogicalProcessors). Passed." -ForegroundColor Green
        $HardwareCheckResult = 0
      }

   # Check for minimum RAM requirement of 4 GB
    if ($totalMemoryInMb -lt 4096) {
        Write-Log "Error      : The system has less than the recommended minimum of 4 GB of RAM. Current RAM: $totalMemoryInMb MB. Failed" -ForegroundColor Red
        $HardwareCheckResult = 1
    } elseif ($totalMemoryInMb -lt 8192) {
        Write-Log "Information: The system meets the minimum RAM requirement of 4 GB. Current RAM: $totalMemoryInMb MB. Passed.`r`nFor better performance, consider using a system with at least 8Gb of memory." -ForegroundColor Green
        $HardwareCheckResult = 0
    } else {
        Write-Log "Information: The system meets the recommended RAM requirement of 8 GB or more. Current RAM: $totalMemoryInMb MB. Passed." -ForegroundColor Green
        $HardwareCheckResult = 0
    }
    
    $referencesToPrint = @()
    $referencesToPrint += $referenceMessages['MEAP1009']
    $referencesToPrint += $referenceMessages['MEAP1010']
    Write-host "`nReferences:`n$($referencesToPrint)"  -ForegroundColor Cyan

    return $HardwareCheckResult
}

Function Test-KCDReadiness {
    [int]$KCDCheckResult = 2; # 0 = success, 1 = error, 2 = warning
    $referencesToPrint = @()
    $referencesToPrint += $referenceMessages['MEAP1011']
    # we already tested if the computer is domain joined at start of the script, return warning if not domain joined since KDC wont be available
    if (-not $isdomainjoined)  {
      Write-Log "Warning: The computer is not domain joined. Kerberos Constrained Delegation (KCD) will not be supported in this environment." -ForegroundColor Yellow
      Write-Log "`nReferences:`n$($referencesToPrint)"  -ForegroundColor Cyan
      return $KCDCheckResult
    }

    # get the domain from the network properties. we use it later to detect disjoint namespace configurations
    $ipglobalprop= [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
 
    # try calling DS api for the computer domain 
    try {
        $computerdomain = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
    } catch {        
      $exchr=$_.Exception
    } 

    # if both globalIP and DS return the same domain name return Success
    if ($ipglobalprop.DomainName -and $computerdomain.Name -and ($ipglobalprop.DomainName -ieq $computerdomain.Name)) {
      Write-Log "Information: The computer is domain joined to '$($computerdomain.Name)'. Kerberos Constrained Delegation (KCD) is supported in this environment." -ForegroundColor Green
      $KCDCheckResult = 0
      Write-Log "`nReferences:`n$($referencesToPrint)"  -ForegroundColor Cyan
      return $KCDCheckResult
    }

    # if we get here and there is no primary DNS suffix then this is already an error as it is unexpected to be empty on a domain joined device
    if ([string]::IsNullOrEmpty($ipglobalprop.DomainName)) {
      Write-Log "Error: The primary DNS suffix of this machine is not set.`r`nOn a domain joined device it is expected that the primary DNS suffix matches the domain the device joined to." -ForegroundColor Red
      $referencesToPrint += $referenceMessages['MEAP1012']
      $KCDCheckResult = 1
    }

    # check if there was an exception calling DS API, if yes based on the error type define a meaningful error message on the possible cause
    $ExchErrMsg=""
    if ($null -ne $exchr) {
      switch ($exchr.ErrorRecord.FullyQualifiedErrorId) {
        ActiveDirectoryObjectNotFoundException {$ExchErrMsg="The device may not be properly joined to Active Directory or a suitable domain controller could not be contacted."}
        ActiveDirectoryOperationException {$ExchErrMsg="An unexpected error occured querying Active Directory."}
        AuthenticationException {$ExchErrMsg="If you run this script under a local administrator account on a domain joined machine, please try to run it under a domain account with adequate privileges."}
      }
                
        Write-Log ([String]::Format("Error: Calling GetComputerDomain failed with error: {0}`r`n{1}`r`nKerberos Constrained Delegation (KCD) may currently not work.",
                      $exchr.InnerException.Message,
                      $ExchErrMsg
                      )
        ) -ForegroundColor Red
        $KCDCheckResult = 1

      } elseif ($ipglobalprop.DomainName -ne $computerdomain.Name) {
        # check for Disjoined Namespace scenario. whilst seldom encountered its painful to troubleshoot if not identified early
      Write-Log ([string]::format("Warning: The machine is domain joined but the primary DNS suffix of this machine '{0}' does not match the domain name '{1}' returned by GetComputerDomain.`r`n
This is creating a Disjoin Namespace configuration. 
A disjoint namespace is more complex to administer, maintain, and troubleshoot than a contiguous namespace and is generally not recommended.",
                        $ipglobalprop.DomainName,
                        $computerdomain.Name
                        )
        ) -ForegroundColor Yellow

        $referencesToPrint += $referenceMessages['MEAP1013']
        # do not overwrite error state
        if ($KCDCheckResult -ne 1) {
          $KCDCheckResult = 2
        }
      }

    Write-Log "`nReferences:`n$($referencesToPrint)"  -ForegroundColor Cyan
    return $KCDCheckResult
}
function Test-NetFXVersionBPA {
    $netVersionCheckResult = 1; # 0 = success, 1 = error, 2 = warning
    $netversion = netfxversion
    
    if($null -eq $netversion) {
        Write-Log ([String]::Format("Error: Failure enumerating the installed .Net Framework version.")) -ForegroundColor Red
        Write-Log ([String]::Format("`r`nReferences:`r`n{0}",
                                    $($referenceMessages['MEAP1007'])
                                  )
                  ) -ForegroundColor Cyan

        return $netVersionCheckResult
    }

    if ($netversion.Release -ilt [int]394802) {
        Write-Log ([String]::Format("Error: The .Net Framework version installed '{0}' reached end of life and is generally no longer supported.`r`nEntra Application Proxy version '1.5.3437.0' and later require .NET version 4.7.2 or higher.",$netversion.Version)) -ForegroundColor Red
        Write-Log ([String]::Format("`r`nReferences:`r`n{0}",
                                    $($referenceMessages['MEAP1007'])
                                  )
                  ) -ForegroundColor Cyan
        return $netVersionCheckResult
    }
  
    if ($netversion.Release -ilt [int]461814) {
        Write-Log ([String]::Format("Warning: The installed .Net Framework version '{0}' is outdated.`r`nEntra Application Proxy version '1.5.3437.0' and later require .NET version 4.7.2 or higher.",$netversion.Version)) -ForegroundColor Yellow
                Write-Log ([String]::Format("`r`nReferences:`r`n{0}",
                                    $($referenceMessages['MEAP1007'])
                                  )
                  ) -ForegroundColor Cyan
        $netVersionCheckResult = 2;
        return $netVersionCheckResult
    }
    
    # if we got here 4.7.2  or higher is installed and we are good to go
    $netVersionCheckResult = 0;
    Write-Log ([String]::Format("Information: The installed .Net Framework version '{0}' is fully supported by Entra Application Proxy.",$netversion.Version ))-ForegroundColor Green
    return $netVersionCheckResult
}

function Test-BranchCache {
  [bool]$BranchCacheTestfailed = $true; # 0 = false, 1 = true
  $PeerSvc = new-object System.ServiceProcess.ServiceController("PeerDistSvc")
  
  If ($PeerSvc.Status -eq "Running") {
    Write-Log "BranchCache service is running on the server. It can cause unexpected issues. Please stop and disable it." -ForegroundColor Red
    Write-Log "`nReference:`n$($referenceMessages['MEAP1005'])" -ForegroundColor Cyan
    $BranchCacheTestfailed = $true
  } else {
    Write-Log "BranchCache service is not running on the server. Passed." -ForegroundColor Green
    $BranchCacheTestfailed = $false
  }
  return ($BranchCacheTestfailed.GetHashCode())
}

function Test-HTTP2Disablement {
    [bool]$HTTP2Testfailed = $false; # 0 = false, 1 = true

    If ($OpSysVerBuild -ge 17763) {

    $regkey = "HKLM:SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp\"
    $name = "EnableDefaultHTTP2"
    $regkeyvalue = Get-ItemProperty -Path $regkey -Name $name -ErrorAction Ignore

    $referencesToPrint = @()
    switch($regkeyvalue.EnableDefaultHTTP2)
     {
      0 {
          Write-Log "Information: The registry key '$name' DWORD with the value '0' in '$regkey' exists. This is a recommended configuration." -ForegroundColor Green
          [bool]$HTTP2Testfailed = $false;
        }
      1 {
          Write-Log "Error:`r`nThe registry key '$name' (DWORD) with the value 1 in '$regkey' exist.`r`nThis configuration is known to cause issue and needs to be corrected.`r`nPlease change its value to '0' and reboot the computer." -ForegroundColor Red
          Write-Log "The HTTP2 protocol is currently not supported between the connector and the backend server.`r`nIf it's not disabled, unexpected issues may occur when accessing applications." -ForegroundColor Red
          [bool]$HTTP2Testfailed = $True;
        }
      Default {
          Write-Log "Error:`r`nThe registry key '$name' in '$regkey'`ndoes not exist or is incorrectly configured.`r`nPlease add it with a value of '0' and reboot the computer." -ForegroundColor Red
          Write-Log "The HTTP2 protocol is currently not supported between the connector and the backend server.`r`nIf it's not disabled, unexpected issues may occur when accessing applications." -ForegroundColor Red
          [bool]$HTTP2Testfailed = $True;
        }
      }
      $referencesToPrint += $referenceMessages['MEAP1000']
     Write-Log "`nReferences:`n$($referencesToPrint)" -ForegroundColor Cyan
   }
  else {
    Write-Log "Skipping Test. This check does not apply to operating systems prior Windows Server 2019." -ForegroundColor Green
   }
   return ($HTTP2Testfailed.GetHashCode())
}

function Test-AzureRootCertificates {
    
   [int]$Rootcertcheckfailed = 0; # 0 = success, 1 = error, 2 = warning
    # List of required Root CA certificate thumbprints (SHA1)
    $requiredRootCAs = @(
    "df3c24f9bfd666761b268073fe06d1cc8d4f82a4",
    "a8985d3a65e5e5c4b2d7d66d40c6dd2fb19c5436",
    "d4de20d05e66fc53fe1a50882c78db2852cae474",
    "58e8abb0361533fb80f79b1b6d29d3ff8d5f00f0",
    "73a5e64a3bff8316ff0edccc618a906e4eae4d74",
    "999a64c37ff47d9fab95f14769891460eec4c3c5"
    )

    $missingRootCA = @()
  # Check if the required Root CA certificates are installed
    $computertrusted = Get-ChildItem -Path cert:\LocalMachine\Root\ | ForEach-Object {
    $_.Thumbprint.ToUpper()
   }
     $missingRootCA = $requiredRootCAs | Where-Object {
     $_ -notin $computertrusted
   }
     # Display the list of missing Root CA certificates
    if ($missingRootCA) {
      Write-Log "Warning: Following Root CA certificate(s) thumbprints is/are missing:`n" -ForegroundColor Yellow
      Write-Log ($missingRootCA -join "`n") -ForegroundColor Yellow
      Write-Log "`nIf the server has unrestricted Internet access, manually installing those certificates should not be required,`r`nWindows will periodically query Windows Update and retrieve missing trusted and untrusted root certificate.`r`nsee also:" -ForegroundColor Cyan
      Write-Log "`nReference:`n$($referenceMessages['MEAP1001'])"  -ForegroundColor Cyan
      Write-Log "In case you have internet access restrictions in place blocking access to ctldl.windowsupdate.com`r`nfollow the instructions provided in the following article" -ForegroundColor Cyan

      $Rootcertcheckfailed=2;
    }
    else {
      Write-Log "Information: There are no missing Root CA certificates. Passed." -ForegroundColor Green
      $Rootcertcheckfailed=0;
    }
  # Display a link to the Azure TLS certificate changes documentation
  Write-Log "`nReference:`n$($referenceMessages['MEAP1006'])"  -ForegroundColor Cyan
  Return $Rootcertcheckfailed
}

#region Endpoint Connectivity Tests
# List of endpoints and ports
$endpoints = @{
    "login.microsoftonline.com" = @{ 
      type = "required"
      ports= @(80,443)
    }
   "crl3.digicert.com" = @{ 
      type = "crl"
      ports= @(80)
    }
   "crl4.digicert.com"= @{ 
      type = "crl"
      ports= @(80)
    }
   "ocsp.digicert.com" = @{ 
      type = "crl"
      ports= @(80)
    }
   "crl.microsoft.com" = @{ 
      type = "crl"
      ports= @(80)
    }
   "oneocsp.microsoft.com"= @{ 
      type = "crl"
      ports= @(80)
    }
}

# helper function to add connector specific endpoint (we retrieve from endpoint file if connector is already installed/configured)
function Set-ConnectorEndpoints {
 if (!$IsServiceInstalled ) {
    Write-Log "Warning: Connector is not installed. Skipping connector specific endpoints." -ForegroundColor Yellow
    return
  }
  
  $path = "C:\ProgramData\Microsoft\Microsoft Entra private network connector\Endpoints\endpoints.txt"
  if (Test-Path $path) {
    $json = Get-Content -Path $path -Raw | ConvertFrom-Json

    foreach ($property in $json.PSObject.Properties) {
      $urls     = $property.Value

      foreach ($url in $urls) {

        # ServiceBus uses sb:// prefix replace with https://
        $SbRegex='(?i)^sb://'
        if ($url -match $SbRegex) {
          $url = [regex]::Replace($url, $sbregex, 'https://')
        }

        # SLB entries are host:port only, prefix with https://
        $SlbRegex = '^(?!\w+://)'
        if($uRL -match $SlbRegex) {
          $url=[regex]::Replace($url, '^(?!\w+://)', 'https://')
        }
      
        $uri = [Uri]$url
        # add to endpoints list if not already present
        if (-not $endpoints.ContainsKey($uri.Host)) {
          $endpoints["$($uri.Host)"] = @{
          type  = $property.Name
          ports = @( $($uri.Port ))
          }
        }
      }
    }
  } else {
    Write-Log "Connector endpoints file not found at $path. Skipping connector specific endpoints." -ForegroundColor Yellow
  }
}

#  helper function to test port connectivity for an individual endpoint and port
function Invoke-TCPPortConnectivity {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$Endpoint,

        [Parameter(Mandatory)]
        [int]$Port,

        [int]$TimeoutMilliseconds = 10000
    )

    $client = [System.Net.Sockets.TcpClient]::new()

    try {
        $task = $client.ConnectAsync($Endpoint, $Port)

        if (-not $task.Wait($TimeoutMilliseconds)) {
            throw "Connection timed out after $TimeoutMilliseconds ms"
        }

        return [PSCustomObject]@{
            Success = $true
            Message = $null
            Error   = $null
        }
    }
    catch {
        return [PSCustomObject]@{
            Success = $false
            Message = "$($_.Exception.InnerException.InnerException.Message)"
            Error   = $_.Exception
        }
    }
    finally {
        $client.Dispose()
    }
}

function Test-TCPConnectivity {
  #start with assumption that connectivity is good
  [bool]$connectivityresultfailed = $false; # 0 = false, 1 = true
  # Ensure connector specific endpoints are included
  Set-ConnectorEndpoints

  $typeAliases = @{
    required = 'Authentication Endpoints'
    crl      = 'Certificate Revocation Lists'
    Bootstrap = 'Bootstrap Endpoints'
    TrustRenewal = 'TrustRenewal Endpoints'
    SLB      = 'Service Load Balancer Endpoints'
  }

  $executionOrder = @('required','crl','Bootstrap','TrustRenewal','SLB')
  $seen = @{}

  foreach ($type in $executionOrder) {
    foreach ($endpoint in $endpoints.GetEnumerator() | Where-Object { $_.Value.type -eq $type }) {

      if (-not $seen.ContainsKey($type)) {
        
        Write-Log "`n`tTesting direct TCP Connectivity to '$($typeAliases[$type])'`n`t============================================================" -ForegroundColor Cyan
        $seen[$type] = $true
      } 

      foreach ($port in $endpoint.Value.ports) {
        $testResult = Invoke-TCPPortConnectivity `
        -Endpoint $endpoint.Key `
        -Port $port

        if ([bool]$testResult.Success) {
          Write-Log "`tPort $($port) is accessible for: $($endpoint.Key)" -ForegroundColor Green
        } else {
          Write-Log "`tPort $($port) is not accessible for: $($endpoint.Key). Test failed with error: '$($testResult.Message)' " -ForegroundColor Red
          # if we got here at least one failure detected, set overall result to false
          [bool]$connectivityresultfailed = $True;
        }
      }
    }
  }
  if ($connectivityresultfailed) {
    Write-Log "`nSome connectivity tests have failed. Please review the above output for details." -ForegroundColor Red
    #$referencesToPrint = @()
    #$referencesToPrint += $referenceMessages['MEAP1008']
    #Write-Log "`nReferences:`n$($referencesToPrint)"  -ForegroundColor Cyan
  } else {
    Write-Log "`nAll connectivity tests passed successfully." -ForegroundColor Green
  }
return ($connectivityresultfailed.GetHashCode())
}

function Invoke-HTTPClientConnectivity{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position=0)]
        [string]$Url,
        
        [Parameter(Mandatory)]
        [int]$Port,
        
        [string]$UserAgent = "MEPNC-Diagnostic",
        [bool]$UseProxy = $true,
        
        [string]$ProxyUrl = $null
    )

    [CertValidationCallback]::Reset()
    # we only receive hostname and port
    # prefixing: port 80 = http ; 443 =https;   custom port = https and port appended
    switch ($Port) {
         80 {$url=[regex]::Replace($url, '^(?!\w+://)', 'http://')}
        443 {$url=[regex]::Replace($url, '^(?!\w+://)', 'https://')}
    default { 
            $url=[regex]::Replace($url, '^(?!\w+://)', 'https://')
            
            if ($url -notmatch ':\d+$') {
                $url = "$url`:$Port"
                }
            }
    }

    $uri = [Uri]$Url
    $targetHost = $uri.Host
    # Create handler with TLS callback
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $webclient = $null

    try {
        if (-not $UseProxy) {
            $handler.UseProxy = $false
        } elseif ($ProxyUrl) {
            $handler.UseProxy = $true
            $handler.Proxy = [System.Net.WebProxy]::new($ProxyUrl)
            try { $handler.Proxy.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials } catch { }
        }

        $webclient = [System.Net.Http.HttpClient]::new($handler)
        $webclient.DefaultRequestHeaders.UserAgent.Clear()
        $webclient.DefaultRequestHeaders.UserAgent.ParseAdd($UserAgent)

        $handler.ServerCertificateCustomValidationCallback = [CertValidationCallback]::GetServerCertificateValidationCallback()
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [CertValidationCallback]::GetServicePointManagerCallback()
        $handler.SslProtocols =  [System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13

        # directly call backend 
        $req1 = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $uri)
        $request1 = $webclient.SendAsync($req1)
        $waitError = $null
        try {
            [System.Threading.Tasks.Task]::WaitAll($request1)   
        } catch { 
            $waitError = $_.Exception;
        }
        if ($request1 -and $request1.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            $response = $request1.Result
        }
      
        $statusCode = $null
        $statusInt = $null
        $statusReason = $null
        $HTTPResponse = $null
        
        if ($response) {
           $statusCode = $response.StatusCode
           try { $statusInt = [int]$response.StatusCode } catch { }
           try { $statusReason = $response.ReasonPhrase } catch { }
        }

        if ($null-ne $statusInt -or $statusCode -or $statusReason) {
           $parts = @()
           if ($null -ne $statusInt) { $parts += $statusInt }
           if ($statusReason) { $parts += $statusReason }
           elseif ($statusCode) { $parts += $statusCode }
           $HTTPResponse = ($parts -join ' ')
        }

        # Copy static values to script hashtables keyed by host
        $cert = [CertValidationCallback]::LastCertificate
        $Sslhr = [CertValidationCallback]::LastErrors

        # if waiterror is not null we consider this a failure, sslhr can show a fail but we ignore ssl chaining fails so debug:($waitError -or $Sslhr -ne [System.Net.Security.SslPolicyErrors]::None) 
        $success = $true
        if ($waitError) {
            $success = $false
        }
        $result = @{}
        $result[$targetHost] = @{
            Success      = $success
            Certificate  = $cert
            SslError     = $Sslhr
            ErrorMessage = $waitError
            StatusCode   = $HTTPResponse
        }
        return $result
    }
    finally {
        if ($response) { try { $response.Dispose() } catch { } }
        if ($req1) { try { $req1.Dispose() } catch { } }
        if ($request1 -and $request1.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { try { $request1.Result.Dispose() } catch { } }
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
        if ($webclient) { try { $webclient.Dispose() } catch { } }
        if ($handler) { try { $handler.Dispose() } catch { } }
    }
}

function Test-HTTPConnectivity {
  $typeAliases = @{
    required = 'Authentication Endpoints'
    crl      = 'Certificate Revocation Lists'
    Bootstrap = 'Bootstrap Endpoints'
    TrustRenewal = 'TrustRenewal Endpoints'
    SLB      = 'Service Load Balancer Endpoints'
  }

  $executionOrder = @('required','crl','Bootstrap','TrustRenewal','SLB')
  $seen = @{}

  foreach ($type in $executionOrder) {
    foreach ($endpoint in $endpoints.GetEnumerator() | Where-Object { $_.Value.type -eq $type }) {

      if (-not $seen.ContainsKey($type)) {
        Write-host "`n`tTesting HTTP Connectivity to '$($typeAliases[$type])'`n`t============================================================" -ForegroundColor Cyan
        $seen[$type] = $true
      } 
      
      # todo:get named proxies from config and pass to function
      # for now we always use system proxy settings
      foreach ($port in $endpoint.Value.ports) {
        $testResult = Invoke-HTTPClientConnectivity `
        -Url $endpoint.Key `
        -Port $port `
        -UseProxy $true
       }
       # check if the webrequest was success or not
       if ($testResult[$endpoint.Key].Success) {
         # check the statuscode. between 200-399 are usually success and redirect events else warning with yellow
         # https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status#client_error_responses
         $statusCode = $testResult[$endpoint.Key].StatusCode

         if ($statusCode -match '^\d+' -and [int]($statusCode -replace '\D.*','') -ge 200 -and [int]($statusCode -replace '\D.*','') -lt 400) {
           Write-Host "`n`tHTTP connectivity to port $($port) is successful for: $($endpoint.Key). Status: $($statusCode)" -ForegroundColor Green
         } else {
           Write-Host "`n`tHTTP connectivity to port $($port) for: $($endpoint.Key) returned status: $($statusCode)" -ForegroundColor Yellow
         }
         
         if ($type -eq 'Bootstrap' -or $type -eq 'TrustRenewal') {
          if($testResult[$endpoint.Key].Certificate.Issuer -notmatch 'Microsoft Corporation') {
            Write-Host "`tWarning: The certificate issuer for '$($endpoint.Key)' is unexpected and indicates TLS Inspection. Actual Issuer: $($testResult[$endpoint.Key].Certificate.Issuer)" -ForegroundColor Yellow
          } 
          Write-Host "`tNote: For $($typeAliases[$type]) endpoints, HTTP status codes like 403 or 404 may be expected depending on the configuration of the backend service." -ForegroundColor Yellow
         }
         
         ##we need to handle 403 and 404 specifically. CRl.Microsoft.com returns 404 and boosttrap does CBA so without sending the cred we get Forbidden but this overlaps with Proxy blocking
       } else {
        $errorDetails = @()
        if ($testResult[$endpoint.Key].SslError -ne [System.Net.Security.SslPolicyErrors]::None) {
          $errorDetails += "SSL Error: $($testResult[$endpoint.Key].SslError)"
          $errorDetails += "Certificate: $($testResult[$endpoint.Key].Certificate)"
        }
        if ($testResult[$endpoint.Key].ErrorMessage) {
          $errorDetails += "Error Message: $($testResult[$endpoint.Key].ErrorMessage.GetBaseException().Message)"
        }
        $errorDetailsString = $errorDetails -join "; "
        Write-Host "`tHTTP connectivity to port $($port) failed for: $($endpoint.Key).`r`n`t$errorDetailsString" -ForegroundColor Red
      }
    }
  }
}

# Example usage:
# Test-HTTPConnectivity -Url @("https://sts.chweisse.info/adfs/ls","https://misosoup.microsoft.com")


#endregion Endpoint Connectivity Tests

function Test-ConnectorCertificate {
  [bool]$connectorCertCheckfailed = $True; # 0 = false, 1 = true
   $referencesToPrint = @()

   try { 
      $ccresult = get-ConnectorCertificate 
      If (!($ccresult.certificate) -and !($ccresult.TrustCertLocation)) { 
        Write-Log  ([String]::Format("Error: Certificate with the thumbprint {0} could not be found in the localmachine store" ,$trustsettingcert)) -ForegroundColor Red;
        break
      } elseIf (!($ccresult.certificate) -and ($ccresult.TrustCertLocation)) { 
        Write-Log  ([String]::Format("Error: Certificate with the thumbprint {0} could not be found in the UserStore",$trustsettingcert)) -ForegroundColor Red; 
        break
      }
      else {
        Write-Log ([String]::Format("Information: Trust Certificate loaded. Success`n")) -ForegroundColor Green
        Write-Log "Certificate Subject`t: $($ccresult.certificate.Subject)" -ForegroundColor Cyan
        Write-Log "Certificate Issuer`t: $($ccresult.certificate.Issuer)" -ForegroundColor Cyan
        Write-Log "Certificate Thumbprint`t: $($ccresult.certificate.Thumbprint)" -ForegroundColor Cyan
        Write-Log "Certificate ValidFrom`t: $($ccresult.certificate.NotBefore)" -ForegroundColor Cyan
        Write-Log "Certificate ValidTo`t: $($ccresult.certificate.NotAfter)" -ForegroundColor Cyan
        Write-Log "Private Key available`t: $($ccresult.certificate.HasPrivateKey)" -ForegroundColor Cyan
        Write-Log "ConnectorID`t`t: $(get-ConnectorID $ccresult.certificate)" -ForegroundColor Cyan
        $connectorCertCheckfailed = $false;
      } 
   } catch { 
      if ($_.Exception.innerException.Message){
        $ErrMsg = [String]::Format("Exception: {0}`nInnerException: {1}",$_.Exception.Message,$_.Exception.innerException.Message)
      } else {
        $ErrMsg = [String]::Format("Exception: {0}",$_.Exception.Message)
      }

      Write-log $ErrMsg -ForegroundColor Red
      $referencesToPrint += $referenceMessages['MEAP1003']
   }

    $referencesToPrint += $referenceMessages['MEAP1002']
    Write-Log "`nReferences:`n$($referencesToPrint)"  -ForegroundColor Cyan

    return ($connectorCertCheckfailed.GetHashCode())
}

function Test-ProxyConfiguration {
  [bool]$ProxyConfigHasErrors = $false; # 0 = false, 1 = true
  Write-Log "Checking Proxy settings in configuration file(s).`r`n" -ForegroundColor Green
  $s_MachConfig = $env:windir + "\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config"
  $s_ExeConfig = $env:ProgramFiles + $C_InstallDir + $C_Config             #inputvalidation missing
  $s_UpConfig = $env:ProgramFiles + $C_InstallDirUpdater + $C_Updaterconfig   #inputvalidation missing

   # Specify the paths to the config files. if the connector is not installed we skip the Exe and Updater config file  
  $pConfigPaths = @(
    $s_MachConfig
    if ($IsServiceInstalled) { $s_ExeConfig }
    if ($IsServiceInstalled) { $s_UpConfig }
  )
  
  if (!$IsServiceInstalled) {
    Write-Log "Warning: The Proxy Connector service was not detected. Checking .Net configuration only`r`n" -ForegroundColor Yellow
  }
  foreach ($pConfigPath in $pConfigPaths) {  
    $proxySettings = $Null
    # Check if the file exists  
    if ((Test-Path $pConfigPath) -AND ([System.IO.Path]::GetExtension($pConfigPath ) -eq '.config')) {  
      # Read the content of the machine.config file  
      [xml]$pConfigXml = Get-Content $pConfigPath -Raw

      # Check if proxy settings are configured
      if ($pConfigXml.configuration.'system.net'.defaultProxy) {
        Write-Log "Proxy settings are configured in $($pConfigPath)."
        try {
          # Extract the proxy address
          $proxySettings = $pConfigXml.configuration.'system.net'.defaultProxy.proxy
          if($proxySettings){
            Write-Log "Proxy Settings:" 
            Write-Log  ([String]::Format("`tProxyAddress: {0}`n`tBypassOnLocal: {1}`n`tUseSystemDefault: {2}`n",$proxySettings.proxyaddress,$proxySettings.bypassonlocal,$proxySettings.usesystemdefault))
          }

          $proxyaddress = $null
          $result=[uri]::TryCreate($proxySettings.proxyaddress, [system.urikind]::Absolute, [ref]$proxyAddress)
          if ($result) {
            if ($proxyaddress.Scheme -eq "http") {
              Write-Log "Passed." -ForegroundColor Green
            } 
            else {
              Write-Log ([String]::Format("The prefix '{0}' is not supported. Ensure the prefix is set to 'http'.Example:`t http://proxy.contoso.com:8080.",$proxyaddress.Scheme)) -ForegroundColor Red
              Write-Log "To correct this issue please open the file $pConfigPath as Administrator and modify the proxy address.`nAfter this you must restart the service." -ForegroundColor Red
              $ProxyConfigHasErrors = $true;
            }
          } 
          else {
            Write-Log "Invalid proxy address format detected. The proxy address must be a valid URI. Example:`t http://proxy.contoso.com:8888.  " -ForegroundColor Red
            Write-Log "`nThis must be corrected. Please open the file $pConfigPath as Administrator and modify the proxy address.`nAfter this you must restart the service." -ForegroundColor Red
            $ProxyConfigHasErrors = $true;
          }
        } 
        catch {
          Write-Log "Unable to retrieve detailed proxy settings from $($pConfigPath). Error: $_" -ForegroundColor Red
          $ProxyConfigHasErrors = $true;
        }
      } 
      else {
        Write-Log "No proxy settings are configured in $($pConfigPath)." -ForegroundColor Cyan
      }
    }
    else {  
        Write-Log "The $($pConfigPath) file does not exist." -ForegroundColor yellow
        #if one of the files is missing we flag this as error as its unexpected.
        $ProxyConfigHasErrors = $true;
    }
  }

  Write-Log "`nChecking WinHTTP Proxy settings`r`n" -ForegroundColor Green
    $isprefix= "^(?<prefix>[^=]+=)"
    $WINHTTPPROXY = New-Object WINHTTP_PROXY_INFO
    if(![WinHttp]::WinHttpGetDefaultProxyConfiguration([ref]$WINHTTPPROXY)) {
      Write-Log "Error getting Winhttp Proxy configuration" -ForegroundColor Red;
      $ProxyConfigHasErrors = $true;
      return
    }
    else {
    if($WINHTTPPROXY.AccessType -eq 'NamedProxy'){
      if($WINHTTPPROXY.Proxy -eq [IntPtr]::Zero) {
        return
      }
      Write-Log "`nProxy Settings configured in WinHttp:" -ForegroundColor Yellow
      Write-Log ([String]::Format("{0}{1}", ("`tAccessType:").PadRight(14), $WINHTTPPROXY.AccessType)) -ForegroundColor Cyan
      Write-Log ([String]::Format("{0}{1}", ("`tProxy:").PadRight(14), $WINHTTPPROXY.Proxy)) -ForegroundColor Cyan
      Write-Log ([String]::Format("{0}{1}", ("`tBypass:").PadRight(14), $WINHTTPPROXY.Bypass )) -ForegroundColor Cyan  
  
      foreach ($prx in $WINHTTPPROXY.Proxy.Split(';',[System.StringSplitOptions]::RemoveEmptyEntries)){
        if ([regex]::IsMatch($prx , $isprefix )){ $prx = $prx.split('=')[1]} 
        $proxy=$null
        if([uri]::TryCreate($prx , [system.urikind]::Absolute, [ref]$proxy)) { 
          if ($proxy.Scheme) {
               Write-Log ([String]::Format("The prefix '{0}' is not supported in WINHTTP.",$proxy.Scheme)) -ForegroundColor Red
               Write-Log "Correct formats are [<protocol>=]<proxy>[:<proxyport>];`n- <proxy> is in the format of an hostname, a fullyQualifiedDNSName or the IP address of a proxy server`n- [<protocol>=] is optional and allows to define proxies for different protocols; eg: http=myproxy;https=sproxy:88" -ForegroundColor Red
               Write-Log "`nUse 'Netsh Winhttp set proxy' to modify/correct the proxy configuration.`n" -ForegroundColor Red
               $ProxyConfigHasErrors = $true;
          }
        }
      }
    }
    else {
      Write-Log "No proxy settings detected in WinHttp." -ForegroundColor Green
      Write-Log ([String]::Format("{0}{1}", ("`tAccessType:").PadRight(14), $WINHTTPPROXY.AccessType)) -ForegroundColor Cyan
      Write-Log ([String]::Format("{0}{1}", ("`tProxy:").PadRight(14), $WINHTTPPROXY.Proxy)) -ForegroundColor Cyan
      Write-Log ([String]::Format("{0}{1}", ("`tBypass:").PadRight(14), $WINHTTPPROXY.Bypass )) -ForegroundColor Cyan  
    }
  }
  return ($ProxyConfigHasErrors.GetHashCode())
}
function AddDebugToConfig ([string] $configFile, [string] $global:logFilePath, [string] $AgentLogFileName) {
        $config = [xml](Get-Content $configFile)
        $systemDiagnostics = $config.configuration["system.diagnostics"]

        if(!$systemDiagnostics)
        {
            $systemNet =  $config.CreateElement("system.diagnostics")
            $config.configuration.AppendChild($systemNet)
            $systemDiagnostics = $config.configuration["system.diagnostics"]
        }

        if(!$systemDiagnostics["trace"])
        {
            $trace = $config.CreateElement("trace")
            $systemDiagnostics.AppendChild($trace)
        }
        
         $systemDiagnostics["trace"].SetAttribute("autoflush", $True)
         $systemDiagnostics["trace"].SetAttribute("indentsize", 4)

        if(!$systemDiagnostics["trace"]["listeners"])
        {
            $listeners = $config.CreateElement("listeners")
            $systemDiagnostics["trace"].AppendChild($listeners)
        }

        if(!$systemDiagnostics["trace"]["listeners"]["add"])
        {
            $add = $config.CreateElement("add")
            $systemDiagnostics["trace"]["listeners"].AppendChild($add)
        }
         $systemDiagnostics["trace"]["listeners"]["add"].SetAttribute("name", "textWriterListener")
         $systemDiagnostics["trace"]["listeners"]["add"].SetAttribute("type", "System.Diagnostics.TextWriterTraceListener")
         $systemDiagnostics["trace"]["listeners"]["add"].SetAttribute("initializeData", $global:logFilePath+$AgentLogFileName)

        if(!$systemDiagnostics["trace"]["listeners"]["remove"])
        {
            $remove = $config.CreateElement("remove")
            $systemDiagnostics["trace"]["listeners"].AppendChild($remove)
        }

        $systemDiagnostics["trace"]["listeners"]["remove"].SetAttribute("name", "Default")
        $config.Save($configFile)

        Write-Host ("`nThe log is stored in: "+$global:logFilePath+$AgentLogFileName +". Restarting the service.`n") -ForegroundColor:Green
    }

function RemoveDebugFromConfig ([string] $configFile) {
        $config = [xml](Get-Content $configFile)
        $systemDiagnostics = $config.configuration["system.diagnostics"]

        if($systemDiagnostics)
        {
            $config.configuration.RemoveChild($systemDiagnostics)
            $config.Save($configFile)
            Write-Log("`nDebug logging has been disabled in config file. Restarting the service.`n") -ForegroundColor:Green
        }
    }

$global:DebuggingEnabled =$null
function QueryCurrentConfig { 
      if ( $null -eq $global:DebuggingEnabled ) 
      {
        $global:DebuggingEnabled=$false
        $configFile = $env:ProgramFiles + $C_InstallDir +  $C_Config

        if ( $configFile -And ([System.IO.Path]::GetExtension($configFile) -eq '.config'))
        {
          $configFileMap = [System.Configuration.ExeConfigurationFileMap]::new()
          $configFileMap.ExeConfigFilename = $configFile
          try
            {
            $config = [System.Configuration.ConfigurationManager]::OpenMappedExeConfiguration($configFileMap, [System.Configuration.ConfigurationUserLevel]::None)
            }
          catch 
            {
            "An error occured loading the configuration file: " + ($_.Exception.InnerException.Errors);
            return $global:DebuggingEnabled
            }
  
          if($config.GetSection("system.diagnostics").ElementInformation.IsPresent -and $config.GetSection("system.diagnostics").Trace.Listeners.ElementInformation.Ispresent)
            {
            foreach ($_ in $config.GetSection("system.diagnostics").Trace.Listeners)
                {
                if($_.Name -eq 'textWriterListener')
                  {
                    $global:DebuggingEnabled= $true;
                    break
                  }
                }
            }
        }
      }
      return $global:DebuggingEnabled
}
function VerifyACLonPath([string] $global:logFilePath) {
     $objSID = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-20")
     $objUser = $objSID.Translate( [System.Security.Principal.NTAccount])
     
     $aclFolder = Get-Acl $global:logFilePath 
     
     
     If ($null -ne $aclFolder) 
      {
        $tempFileSystemRights= " "
        $tempInheritanceFlags= " "        

        foreach ($item in $aclFolder.Access)
         {
          if (($item.AccessControlType -eq "Allow") -and ($item.IdentityReference -eq $objUser.value))
           {
             $tempFileSystemRights= $tempFileSystemRights + $item.FileSystemRights
             $tempInheritanceFlags= $tempInheritanceFlags + $item.InheritanceFlags        
           }
         }

         If (($tempFileSystemRights.IndexOf("FullControl") -gt -1) -or (($tempFileSystemRights.IndexOf("Read") -gt -1) -and ($tempFileSystemRights.IndexOf("Write") -gt -1)))
              {
                if ($tempInheritanceFlags.IndexOf("ObjectInherit") -gt -1) {Return $True}
              }
       }    
      Return $False  
    }

function Information([String] $AgentServiceName, [string] $global:logFilePath, [string] $AgentLogFileName) {
        Write-Host ("`nThis script can be used to activate / deactivate debug logging for the $AgentServiceName service.")
        Write-Host ("`nUse the switch -On to turn on the debug logging.")
        Write-Host ("Use the switch -Off to turn off the debug logging.")
        Write-Host ("Use the parameter -logFilePath to specify a directory other than the default. (example: -logFilePath C:\MSLOG\)")
        Write-Host ("Use the parameter -QueryConfig to see the current debug configuration.")
        Write-Host ("`nBy default the log is stored in: "+$global:logFilePath+$AgentLogFileName)
        Write-Host ("`nBefore you activate the debug logging with a non-default logFilePath, please ensure the following:") -ForegroundColor:Yellow
        Write-Host ("`nThe log folder does exists.")
        Write-Host ("The Network Service account has at least read & write permission in the folder.")
        Write-Host ("`nPlease note that the script with parameters -On/-Off restarts the $AgentServiceName service.`n") -ForegroundColor:Red
    }
     
#function RestartService ([string] $AgentServiceName) {
#     Restart-Service -Name $AgentServiceName
#     $connectorService = Get-Service -Name $AgentServiceName
#    
#     if($connectorService.Status -ne "Running") {
#        Write-Log "`nThe $AgentServiceName Service did not start properly. Please restart the Service`n" -ForegroundColor:Red
#      }
#        
#     if($connectorService.Status -eq "Running") {
#        Write-Log "`nThe operation has been completed successfully. The $AgentServiceName Service is running.`n" -ForegroundColor:Green
#      }
#    }

function RestartServicev2 ([string] $AgentServiceName) {
  
  $svc = new-object System.ServiceProcess.ServiceController($AgentServiceName) #Microsoft Entra private network connector

  try {
    #invoke stop then monitor for status change with timout
    Write-Log "Attempting to stop the Service: $($svc.DisplayName) ($($svc.Name))." -ForegroundColor Yellow
    $svc.Stop()
    $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[timespan]::new(0,0,30))
  }
  catch {
     # if timeout exception occurs we try to get the PID and force stop the process
     # this should end with an Server stop error in SystemLog too
    if ($_.FullyQualifiedErrorId -eq [System.TimeoutException].Name) {
           
      Write-Log "A Timeout occured while stopping the service: $($svc.DisplayName) ($($svc.Name)). Trying to terminating the process forcefully" -ForegroundColor Red
      $procid=(get-wmiobject win32_service -Filter "Name='$($svc.Name)'").ProcessId
       
      # if  processid is 0 the service stopped gracefully
      if ($procid -ne 0 ) {
        Write-Log "Force Stopping process: $($svc.DisplayName) ($($svc.Name)) with ProcessId: $($procid)" -ForegroundColor Red
        Stop-Process -Id $procid -Force -ErrorAction SilentlyContinue
      }
    }
  }
  # refresh the status of the process even if the service is forced terminated as it may not reflect immediatelly
  # to prevent potential deadlocks, in the worse case even force stop may hang lets only wait for the stop for max 10 sec
  $i=0
  do {
    Start-Sleep -Seconds 1
    $i++
    $svc.Refresh()
  } while ( ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) -and $i -lt 10 )

  #if we get here the service stopped and we can invoke a restart, give it a timeout of xx seconds
  if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
    try {
      Write-Log "Attempting to restart the Service : $($svc.DisplayName) ($($svc.Name))." -ForegroundColor Yellow
      $svc.Start()
      $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[timespan]::new(0,0,30))
    }
    catch {
        if ($_.FullyQualifiedErrorId -eq [System.TimeoutException].Name) {
        Write-Host "A Timeout occured while starting the Service: $($svc.DisplayName) ($($svc.Name)). Please verify the service status manually." -ForegroundColor Red          
        }
    }
  }
}
    
Function ConfigureAgentLogging([bool] $On) {
  
  Clear-Host
  $FileVersionCheck = Join-Path -Path $env:ProgramFiles -ChildPath $C_InstallDir$C_Exe
  $FileVersion =[System.Diagnostics.FileVersionInfo]::GetVersionInfo($FileVersionCheck).FileVersion
  #only execute if the service is running an older version than  1.5.4892.0
  if ($FileVersion -lt $LatestVersion) {
    if ($On) {Write-Host "`nA Legacy Version ($FileVersion) of the Connector has been detected. We recommend upgrading to the latest version." -ForegroundColor:Red }
    $AgentConfigFile = $env:ProgramFiles + $C_InstallDir +  $C_Config
    $AgentDefaultLogFolder = $C_PD
    $AgentServiceName = $C_PD
         
    $global:logFilePath=$Env:ALLUSERSPROFILE+"\Microsoft\"+$AgentDefaultLogFolder+"\"

       if ($On -eq $True) 
        {
          if (( VerifyACLonPath $global:logFilePath) -eq $True)    
             {
             AddDebugToConfig $AgentConfigFile $global:logFilePath $AgentLogFileName |out-null
             RestartServicev2 $AgentServiceName
             }
          else    
             {
               Write-Host "`nThe NETWORK SERVICE has no appropriate permissions on the log folder $global:logFilePath . Please fix it and try it again." -ForegroundColor:Red
               Write-Host "Please note: The script checks only explicit rights assignement. Rights based on group membership are not checked.`n" -ForegroundColor:White
               Information $AgentServiceName $global:logFilePath $AgentLogFileName
             }  
         }     
        else
         {
         RemoveDebugFromConfig $AgentConfigFile | Out-Null
         RestartServicev2 $AgentServiceName
         }
    } 
}

##New functions
Function EnableDebugEvents ($events) {
  $Global:SessionDebugEnabled = $false  #applies to SessionDebug only
	ForEach ($evt in $events)
	{
		$TraceLog = New-Object System.Diagnostics.Eventing.Reader.EventlogConfiguration $evt

		if ($TraceLog.LogName -like "*Session*")
		{       
      if($TraceLog.IsEnabled -eq $true) {
        Write-Host "Session Trace is already enabled. No changes made." -ForegroundColor Yellow
        $Global:SessionDebugEnabled = $true
      }
      else {
        $TraceLog.IsEnabled = $true
			  $TraceLog.SaveChanges()
		  } 
    }
		elseif($TraceLog.IsEnabled -eq $false) 
		{
			$tracelog.MaximumSizeInBytes = '40000000'
			$TraceLog.IsEnabled = $true
			$TraceLog.SaveChanges()
		} 
	}
}

Function StartWindowsInstallerLogging {
       Push-Location $TraceDir
       Set-Location -Path "HKLM:\Software\Policies\Microsoft\Windows"

       if (-not(Test-Path -Path ".\Installer")) {
          New-Item "Installer"
       }

       If (Test-RegistryValue -Name "Logging" -Path "HKLM:\Software\Policies\Microsoft\Windows\Installer") {
        Remove-ItemProperty -Path .\Installer -Name "Logging" 
       }
       
       New-ItemProperty -Path .\Installer -Name "Logging" -Value "voicewarmupx"  -PropertyType "String"       
       Pop-Location     
       return $ReturnValue
}

Function StopWindowsInstallerLogging {
     Push-Location $TraceDir
     Set-Location -Path "HKLM:\Software\Policies\Microsoft\Windows"
     Remove-Item -Path ".\Installer" -Recurse
     Pop-Location     
}

Function Test-RegistryValue {
    param(
        [Alias("PSPath")]
        [Parameter(Position = 0, Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [String]$Path,
        [Parameter(Position = 1, Mandatory = $true)]
        [String]$Name
    ) 

    process {
        if (Test-Path $Path) {
            $Key = Get-Item -LiteralPath $Path
            if ($Key.GetValue($Name, $null) -ne $null) {
                    $true
            } else {
                $false
            }
        } else {
            $false
        }
    }
}

Function AppProxyTraceStart {
    Push-Location $TraceDir
    ForEach ($ets in $AppProxyTraceOn ) {
        cmd /c $ets |Out-Null
    }
    Pop-Location      
}

Function ServiceTraceStart {
        Push-Location $TraceDir
        ConfigureAgentLogging -On $True
        Pop-Location
}

Function FlushKerberosCache {
       Get-WmiObject Win32_LogonSession | Where-Object {$_.AuthenticationPackage -ne 'NTLM'} | ForEach-Object {klist.exe purge -li ([Convert]::ToString($_.LogonId, 16))} | Out-Null
}

Function LogManStart {
    Push-Location $TraceDir
	    ForEach ($ets in $LogmanOn) {
        cmd /c $ets |Out-Null
	    } 
    Get-Process | Format-Table Name, Id, Description, FileVersion, Company, CPU, HandleCount, NPM, PM, WS, VM, Path | Out-String -Width 4096 | Out-File $env:ComputerName"-Process-Details-Before.txt"
    Pop-Location
}

Function EnableNetlogonDebug {
    $key = (get-item -PATH "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon")
    $subkey = $key.OpenSubKey("Parameters",$true)
    Write-Host "Enabling Netlogon Debug Logging" -ForegroundColor Cyan

    $subkey.SetValue($setDBFlag,$setvalue,$setvaltype)

    Write-Host "Increasing Netlogon Debug Size to 100 MB" -ForegroundColor Cyan
    $subkey.SetValue($setNLMaxLogSize,$setvalue2,$setvaltype2)

    #cleanup and close the write  handle
    $key.Close()
}
  
Function AllOtherLogs {
    Push-Location $TraceDir
        ForEach ($o in $others) {
  		    cmd.exe /c $o |Out-Null
		    }
        Get-DnsClientCache | Format-List | Out-File $env:ComputerName"-ClientDnsCache-before.txt"
        Clear-DnsClientCache
    Pop-Location
}

Function AppProxyTraceStop {
    Push-Location $TraceDir
    cmd /c $AppProxyTraceOff  |Out-Null
    Pop-Location
}

Function PerfmonStart {
    Push-Location $TraceDir

    $CreateAADAPPerf = 'Logman.exe create counter AADAPPerf -o ".\%COMPUTERNAME%_AADAPPerf.blg" -f bincirc -max 512 -v mmddhhmm -c "\' + $C_PD + '\*" "\LogicalDisk(*)\*" "\Memory\*" "\Process(*)\*" "\Processor(*)\*" "\TCPv4\*" "\Network Adapter\*" "\IPv4\*" -si 0:00:05'
    $StartAADAPPerf = 'Logman.exe start AADAPPerf'

    cmd.exe /c $CreateAADAPPerf |Out-Null
    cmd.exe /c $StartAADAPPerf |Out-Null
    Pop-Location
}

Function PerfmonStop {
    Push-Location $TraceDir
    
    $DisableAADAPPerf = 'Logman.exe stop AADAPPerf'
    $DeleteAADAPPerf  = 'Logman.exe delete AADAPPerf'

    cmd.exe /c $DisableAADAPPerf |Out-Null
    cmd.exe /c $DeleteAADAPPerf |Out-Null
  
    Pop-Location
}

Function LogManStop {
    Push-Location $TraceDir
    ForEach ($log in $LogmanOff) {
  		cmd.exe /c $log |Out-Null
    }
      Get-Process | Format-Table Name, Id, Description, FileVersion, Company, CPU, HandleCount, NPM, PM, WS, VM, Path | Out-String -Width 4096 | Out-File $env:ComputerName"-Process-Details-After.txt"
    Pop-Location
}

Function ServiceTraceStop {
      ConfigureAgentLogging -On $false
}

Function DisableNetlogonDebug {
    $key = (get-item -PATH "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon")
    $subkey = $key.OpenSubKey("Parameters",$true)

    # Configure Keys based on initial configuration; if the keys did not exist we are also removing the keys again. else we set the old value
    if ([string]::IsNullOrEmpty($orgdbflag)) { 
        $subkey.deleteValue($setDBFlag)
	  }
    else {
        $subkey.SetValue($setDBFlag,$orgdbflag,$setvaltype)
	  }

    if ([string]::IsNullOrEmpty($orgNLMaxLogSize)) { 
        $subkey.deleteValue($setNLMaxLogSize)
	  }
    else {
        $subkey.SetValue($setNLMaxLogSize,$orgNLMaxLogSize,$setvaltype2) 
	  }
    $key.Close()
}

Function NetshTraceFix {
   $LogFix = 'netsh trace start capture=yes scenario=NetConnection capturetype=physical traceFile=.\%COMPUTERNAME%-HTTP-network.etl correlation=no report=disabled maxSize=1 fileMode=circular overwrite=yes >NUL 2>&1',`
   'netsh trace stop >NUL 2>&1'
    Push-Location $TraceDir
      ForEach ($ets in $LogFix) {
      	cmd.exe /c $ets |Out-Null
		  }
    Pop-Location
}

Function DisableDebugEvents ($events) {
    ForEach ($evt in $events) {
    
      $TraceLog = New-Object System.Diagnostics.Eventing.Reader.EventlogConfiguration $evt
		  
      if ($TraceLog.LogName -like "*Session*")
		  {       
			  if($TraceLog.IsEnabled -eq $true -and $Global:SessionDebugEnabled -eq $true) {
          Write-Host "Session Trace was running prior from running this script. No changes made." -ForegroundColor Yellow
          continue
        }
      } 

      if ($TraceLog.IsEnabled -eq $true)  {
			  $TraceLog.IsEnabled = $false
			  $TraceLog.SaveChanges()
      } 
    }
}

Function ExportEventLogs {
    Param(
		[parameter(Position=0)]
		$events,
		[parameter(Position=1)]
		$RuntimeInMsec
		)
    
    ForEach ($evts in $events) {
        $expfilter= '*' #default filter
        #Sec events can be very large; in tracing mode we only  care about the events whilst the trace ran
        #query filter for export is  timebased and calculated on the time the trace collection started and ended + an offset of 5 minutes
         if ($evts -eq 'Security')
            {
            if($FullSecLog -eq $False)
                {
                #"create export filter with : "+$RuntimeInMsec
                $expfilter= '<QueryList>' + '<Query Id="'+0+'" Path="'+$evts+'"><Select Path="'+$evts+'">'+"*[System[TimeCreated[timediff(@SystemTime) &lt;= $RuntimeInMsec]]]"+'</Select></Query></QueryList>'
                }
            }

        Push-Location $TraceDir
		# Replace slashes in the event filename before building the export paths
		$evtx = [regex]::Replace($evts,"/","-")
		$evttarget = $TraceDir +"\"+ $env:ComputerName + "-" + $evtx+".evtx"
		$EventSession = New-Object System.Diagnostics.Eventing.Reader.EventLogSession
		$EventSession.ExportLogAndMessages($evts,'Logname',$expfilter,$evttarget)
		Pop-Location
    }
}

Function GatherTheRest {
    Push-Location $TraceDir
    ForEach ($logfile in $Filescollector) {
		  cmd.exe /c $logfile | out-null
    }
    
    Get-DnsClientCache | Format-List | Out-File $env:ComputerName"-ClientDnsCache-after.txt"
    VerifyNetFX | out-file $env:COMPUTERNAME-NET-version.txt
    Get-WindowsUpdateHTMLReport | out-file $env:COMPUTERNAME-WindowsPatches.html

	  $SecEdit = "secedit /export /cfg " + $TraceDir + "\" + $env:ComputerName + "-" + "secpolicy.inf /log "+ $TraceDir + "\" + $env:ComputerName + "-" + "secpolicy.log"
    cmd.exe /c $SecEdit | out-null
    
    try { $connectorID = get-ConnectorID ((get-ConnectorCertificate).certificate) 
        [String]::Format("Hostname: {1}`nConnectorID: {0}" ,$connectorID, $env:ComputerName) |out-file $env:ComputerName"-connectorID.txt"
    } catch { 
      if ($_.Exception.innerException.Message){
        [String]::Format("Exception: {0}`nInnerException: {1}",$_.Exception.Message,$_.Exception.innerException.Message) |out-file $env:ComputerName"-connectorID.txt"
        } else {
          [String]::Format("Exception: {0}",$_.Exception.Message) |out-file $env:ComputerName"-connectorID.txt"
        }
    }
	
	Pop-Location  
}

Function GetAADAPConfig {
        Push-Location $TraceDir   
	
        Write-Host "Exporting certs..." -ForegroundColor Cyan

        get-childitem Cert:\LocalMachine\My | format-list * | Out-file $env:ComputerName"-PS-Certs-LocalMachine-MY.txt"
        get-childitem Cert:\LocalMachine\CA | format-list * | Out-file $env:ComputerName"-PS-Certs-LocalMachine-Intermediate.txt"
        get-childitem Cert:\LocalMachine\ROOT | format-list * | Out-file $env:ComputerName"-PS-Certs-LocalMachine-Root.txt"

        # Export connector Computer Object Attributes
        
        Write-Host "Retrieving Connector-server computer attributes from Active Directory..." -ForegroundColor Cyan

        if ($isdomainjoined -eq $True ) {    #update to better handle errors
           ([adsisearcher]"(&(name=$env:computername)(objectClass=computer))").findall().Properties | Format-List | Out-file $env:ComputerName"-AD-Attributes.txt"
          }
         
        Write-Host "Copying connector debug logs..." -ForegroundColor Cyan
        Copy-Item -Path $env:ProgramData"\Microsoft\"$C_PD"\" -Destination .\debug\ -Recurse -Filter *.*

        Write-Host "Copying connector install logs..." -ForegroundColor Cyan
        Copy-Item -Path $env:Temp -Destination .\install\ -Filter Microsoft_Azure_Active_Directory_Application_Proxy_Connector*.*

        Pop-Location
}

Function GetAADAPConfig2 {
        Push-Location $TraceDir   
    
        Copy-Item  -Path $env:ProgramFiles''$C_InstallDirUpdater''$C_Updaterconfig -Destination $env:ComputerName-$C_Updaterconfig
        Copy-Item  -Path $env:ProgramFiles''$C_InstallDir''$C_Config -Destination $env:ComputerName-$C_Config
        
        $FileVersionCheck = $env:ProgramFiles + $C_InstallDir + $C_Exe
        $FileVersionOut =   $env:ComputerName + "-ConnectorVersion.txt"
        [System.Diagnostics.FileVersionInfo]::GetVersionInfo($FileVersionCheck).FileVersion | Out-File -FilePath .\$FileVersionOut
 
        Pop-Location
}
#cloning from ADFSTracing the .Net verification calls
function netfxversion {
  $fx=[PSCustomObject]@{};
  $fx| Add-Member -MemberType NoteProperty -Name 'Release' -Value ((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full").Release)
  foreach ($fxver in ($fxversions.GetEnumerator() | Sort-Object -Property Value )) { 
      if (($fx.Release -eq $fxver.Value) -ne 0) { 
          $fx | Add-Member -MemberType NoteProperty -Name 'Version' -Value ($fxver.Key.ToString()) 
      } 
  }

  if ($fx.Release -ilt [int]394802) { 
      $fx | Add-Member -MemberType NoteProperty -Name 'LifecycleState' -Value 'has reached end of life. Minimum supported version .Net 4.6.2' 
  }
  else { $fx | Add-Member -MemberType NoteProperty -Name 'LifecycleState' -Value 'supported by Lifecycle.' }
return $fx
}

function VerifyNetFX {
  $nfx = [PSCustomObject]@{}
  $cSP = [Net.ServicePointManager]::SecurityProtocol
  $SUSC= switch ((get-itemproperty -PATH "HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319").SchUseStrongCrypto)  {   
    $null {"not configured"} 
    0 {"explicitly disabled by registry"} 
    1 {"explicitly enabled by registry"}  
  }
  
  $SDTV= switch ((get-itemproperty -PATH "HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319").SystemDefaultTlsVersions) {   
    $null {"not configured"} 
    0 {"explicitly disabled by registry"} 
    1 {"explicitly enabled by registry"}  
  }

  $fxr = netfxversion
  $nfx | Add-Member -MemberType NoteProperty -Name '.Net-Release' -Value ([String]::Format([CultureInfo]::InvariantCulture, "{0} {1} is {2}", $fxr.Release,$fxr.Version,$fxr.Lifecyclestate))
  
  if($fxr.Release -ilt [int]461808) {
    $nfx | Add-Member -MemberType NoteProperty -Name 'Warning' -Value ("The .Net Framework version is not supported by the Entra Connector.`r`nStarting with Connector Version 1.5.3437.0, .Net Framework 4.7.2 or higher is required.")
  }

  $nfx | Add-Member -MemberType NoteProperty -Name 'ServicePoint' -Value ("SSL/TLS Protocols available: " + $cSP)

  if (($cSP -split ', ' ) -contains 'TLS12' -or ($cSP -split ', ' ) -contains 'SystemDefault') {
    $nfx | Add-Member -MemberType NoteProperty -Name 'Information' -Value ("The Script detected that StrongCrypto is enabled`neither by default (2019 or higher) or via Registry")
  }
  else {
    $nfx | Add-Member -MemberType NoteProperty -Name 'Critical' -Value ("Current Configuration implies TLS1.2 is NOT enabled for .Net Framework`n")
  }

  $nfx | Add-Member -MemberType NoteProperty -Name 'SchUseStrongCrypto' -Value $SUSC
  $nfx | Add-Member -MemberType NoteProperty -Name 'SystemDefaultTlsVersions' -Value $SDTV

return $nfx
}

function Get-NetframeworkInstalledUpdates {
    $updates = New-Object -ComObject "Microsoft.Update.Session"
    $searcher = $updates.CreateUpdateSearcher()
    $historyCount = $searcher.GetTotalHistoryCount()
    #Queryhistory will fail if HistoryCount returned is 0 so check this before calling QueryHistory to avoid errors in case there is no update history at all on the system
    $updateHistory = if ($historyCount -gt 0 ) { $searcher.QueryHistory(0,$historyCount ) }

    # This will return a list of all updates installed over the existence of this system including Defender, Malicious Software Removal Tool etc..
    # We only care about Framework Cumulative Updates here (the last 5x) that got successfully installed
    try {
        $updatelist =  ($updateHistory | Where-Object { ($_.Title.Contains('Cumulative Update for .NET Framework')) -and $_.ResultCode -eq 2})[0..4] |
        Select-Object -Property @{Name='Installation time'; Expression={$_.Date}},
        @{Name='Title (KB)'; Expression={$_.Title}},
        @{Name='KB Number'; Expression={
                                    [regex]::replace($_.Title, '.*\(KB(\d+)\).*', 'KB$1')
                                    } },
        @{Name='Support Url'; Expression={
                                    [regex]::replace($_.Title, '.*\(KB(\d+)\).*', 'https://support.microsoft.com/help/$1')
                                    } }|
        Sort-Object -Property 'Title (KB)' -Unique |
        Sort-Object -Property 'Installation time' -Descending
    } catch {}

    if ($null -eq $updatelist) {
        $htmlTable = "<p><b>Windows Update history returned no results.</b><br>.NET Framework Updates may not have been installed to date.</p>"
        
    } else {
        $htmlTable = $updatelist | convertto-html -Property 'Installation time','KB Number', 'Title (KB)', 'Support Url' -Fragment
    }
    return $htmlTable
}

function Get-InstalledWindowsUpdates {
    #we use get-hotfix to get the classic output of installed updates it will not return optional updates though
    $htmlTable = get-hotfix | 
    Sort-Object -Descending InstalledOn | 
    select-object @{Name='Support Url'; Expression={$_.Caption}}, 
    @{Name='Update type'; Expression={$_.Description}}, 
    @{Name='KB Number'; Expression={$_.HotFixId}},
    @{Name='Installation time'; Expression={$_.InstalledOn}},
    InstalledBy | 
    convertto-html -Property 'Installation time','Update type','KB Number',InstalledBy,'Support Url' -Fragment

    return $htmlTable
}

function Get-WindowsUpdateHTMLReport {
$htmlTemplate = @"
    <html>
        <head>
        <style>
            body {
                font-family: "Segoe UI", Arial, sans-serif;
                font-size: 10pt;
                background-color: #fafafa;
                color: #333;
                margin: 20px;
            }

            table {
                border-collapse: separate;
                border-spacing: 0;
                width: 100%;
                background-color: #fff;
                border-radius: 8px;
                box-shadow: 0 2px 8px rgba(0, 0, 0, 0.1);
                overflow: hidden;
            }

            th {
                background-color: #4f6ef7;
                color: #fff;
                text-align: left;
                padding: 10px;
                font-weight: 600;
                border-right: 1px solid #3e57cc;
            }

            td {
                background-color: #f9f9f9;
                padding: 8px 10px;
                border: 1px solid #e0e0e0;
            }

            tr:hover td {
                background-color: #eef3ff;
            }

            th:first-child, td:first-child {
                border-left: none;
            }

            th:last-child, td:last-child {
                border-right: none;
            }    
</style>
</head>
<body>
<h2>Hotfix Information for: $env:COMPUTERNAME</h2>
    $(Get-InstalledWindowsUpdates)
<h2>.Net Framework Cumulative Updates - History (last 5)</h2>
    $(Get-NetframeworkInstalledUpdates)
</body>
</html>
"@

return $htmlTemplate
}

Function EndOfCollection {
    $date = get-date -Format yyyy-dd-MM_hh-mm
    $computername = (Get-Childitem env:computername).value
    $zip = $computername + "_MEAP_traces_"+$date
    $datafile = "$(Join-Path -Path $path -ChildPath $zip).zip"

    Write-Host "Creating Archive File" -ForegroundColor Cyan
    Add-Type -Assembly "System.IO.Compression.FileSystem" ;
    [System.IO.Compression.ZipFile]::CreateFromDirectory($TraceDir, $datafile)

    Write-Host "Archive File created in $datafile" -ForegroundColor Cyan
    Write-Host "You can now share the archive file with Microsoft Support" -ForegroundColor Cyan

    # Cleanup the Temporary Folder (if error retain the temp files)
    if(Test-Path -Path $Path) {
		Write-Host "Removing Temporary Files" -ForegroundColor Cyan
		Remove-Item -Path $TraceDir -Force -Recurse | Out-Null
    }
    else {
		Write-Host "The Archive could not be created. Keeping Temporary Folder $TraceDir" -ForegroundColor Red
		New-Item -ItemType directory -Path $Path -Force | Out-Null
    }
    	Write-Host "The data collection has been finished." -ForegroundColor Green
}

function ConsoleEula {
    foreach ($element in $ToolDescription) 
    {
        if($element.Console){    
        Write-Host $element.Text -ForegroundColor $element.Console
        }
        Else{ Write-Host $element.Text }
    }
}

function Write-Log {
  param (
      [Parameter(Mandatory=$true)]
      [string]$Message,

      [Parameter(Mandatory=$false)]
      $ForegroundColor
  )
  
  # Get the current timestamp in aUTC
  $Timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

  if ($testpilot){
  # Determine the calling function name and script line number
     $CallingFunction = (Get-PSCallStack)[1].FunctionName
     $ScriptLineNumber = $MyInvocation.ScriptLineNumber

  # Prepend the timestamp, calling function name, and line number to the message
  $LogMessage = "[$Timestamp][$($CallingFunction):$($ScriptLineNumber)] $Message"
  } else {
  $LogMessage = $Message
  }
  # If a temporary log file path is defined, append the log message to it
  if ($tmpFile) {   Add-Content -Path $tmpFile -Value $LogMessage }

  # Write the message to the console with optional formatting
  if ($ForegroundColor) { Write-Host -ForegroundColor $ForegroundColor $Message } 
  else { Write-Host $Message }

}

Function Invoke-BPA {
  
  $DetectedIssues = @{ 
    warnings = 0
    errors = 0
    info = 0
    skipped= 0
  }

  # Define which BPA tests to perform
  # Run : $true means always execute; using $IsServiceInstalled means run the test only if the connector service is installed/detected
  # Order defines the sequence of execution
  $FunctionsToRun = @{
    "Test-OSVersionSupport" = @{ 
      DisplayName = "Operating System"
      Run= $true
      Order = 1
      }
    
    "Test-HardwareSupport" = @{ 
      DisplayName = "Hardware Sizing"
      Run= $true
      Order = 2
      }
    "Test-KCDReadiness"= @{ 
      DisplayName = "Kerberos Constrained Delegation (application proxy-only)"
      Run= $true
      Order =  3
      }
    "Test-NetFXVersionBPA" = @{ 
      DisplayName = ".Net Framework Version"
      Run= $true
      Order =  4
      }
    "Test-ProxyConfiguration"= @{ 
      DisplayName = "HTTP Proxy Configuration"
      Run= $true
      Order = 5
      }
    "Test-BranchCache"= @{ 
      DisplayName = "BranchCaching (application proxy-only)"
      Run= $true
      Order = 6
      }
    "Test-HTTP2Disablement"= @{ 
      DisplayName = "HTTP2 Disablement (application proxy-only)"
      Run= $true
      Order = 7
      }
    "Test-AzureRootCertificates"= @{ 
      DisplayName = "Azure Root Certificates"
      Run= $true
      Order = 8
      }
    "Test-TCPConnectivity" = @{ 
      DisplayName = "TCP Connectivity "
      Run= $true
      Order =  9
      }
    "Test-HTTPConnectivity" = @{ 
      DisplayName = "HTTP Connectivity"
      Run= $true
      Order =  10
      }
    "Test-ConnectorVersion" = @{ 
      DisplayName = "Connector Version"
      Run= $IsServiceInstalled
      Order = 11
      }
    "Test-ConnectorCertificate" = @{ 
      DisplayName = "Connector Certificate"
      Run= $IsServiceInstalled
      Order = 12
      }
    "Test-ServiceAccount"= @{ 
      DisplayName = "Connector Accounts"
      Run= $IsServiceInstalled
      Order = 13
      }
}

  $BPAbanner = @"
===========================================================================================
              Microsoft Entra Private Connector - Best Practice Analyzer

  Disclaimer:
  Please note that it is not assured that these steps will solve the issue you are trying 
  to troubleshoot.
  Regardless, they are necessary and could potentially help you prevent further problems.
===========================================================================================


"@

 $BPAFooter= @"


==============================
  The BPA analysis finished.
==============================


"@

  Write-Log $BPAbanner -ForegroundColor Green

  $i=1;
  foreach ($fn in ($FunctionsToRun.Keys | Sort-Object { $FunctionsToRun[$_].Order }) ) {
       
    if ($FunctionsToRun[$fn].Run) {
      Write-Log "`r`nCheck $($i): Validating $($FunctionsToRun[$fn].DisplayName)" -ForegroundColor Yellow
      Write-Log "===============================================================`n" -ForegroundColor Yellow
      #output is written by functions $fn we only count the result states for the summary
      switch (& $fn) {
        0 { 
          $DetectedIssues['info']++
        }
        1 { 
          $DetectedIssues['errors']++
        }
        2 { 
          $DetectedIssues['warnings']++
        }
      }
      $i++
    } 
    else {
      Write-Log "`r`nCheck $($i): Validating $($FunctionsToRun[$fn].DisplayName) - Skipped" -ForegroundColor Yellow  # maybe we should add a reason why skipped
      Write-Log "===============================================================`n" -ForegroundColor Yellow
      $DetectedIssues['skipped']++
      $i++
    }
}

  Write-Log $BPAFooter -ForegroundColor Green

  Write-Log ([String]::Format("BPA Analysis results are as followed:`r`nError(s): {0}`r`nWarning(s): {1}`r`nSuccess: {2}`r`nSkipped: {3}",
                              ($DetectedIssues['errors']).tostring().PadLeft(7),
                              ($DetectedIssues['warnings']).tostring().PadLeft(5),
                              ($DetectedIssues['info']).tostring().PadLeft(8),
                              ($DetectedIssues['skipped']).tostring().PadLeft(8)

                             )
            )  -ForegroundColor Cyan
  
  If ($DetectedIssues['errors'] -ne 0) {
   Write-Log "`r`nPlease verify and fix the detected issues (if applicable) before you start the data collection. Thank you!" -ForegroundColor Red
   Write-Log "In case of any questions, please contact the Support Engineer working with you.`n" -ForegroundColor Red
  }
}
#endregion

#Region UX
## WPF-based UI components (migrated from Windows Forms)
$ToolDescription = @(
   @{ Text = "IMPORTANT - PLEASE READ IT - IMPORTANT"; ; Bold = $true; Indent = $false ; Color = "Red"; Console="Red" }
   @{ Text = "___"; Bold = $false; Indent = $false}
   @{ Text = "The purpose of the Data Collector Script is to collect all the data that might be required to troubleshoot the issue you reported to the Microsoft Customer Support Services (CSS) in an efficient way."; Bold = $false; Indent = $false ; Color = "Green"; Console = "Green"}
   @{ Text = "This Data Collector Script collects the following information:"; Bold = $false; Indent = $false ; Color = "Green"; Console = "Green"}
   @{ Text = "- Registry hives (SCHANNEL, WinHTTP, Microsoft Entra application proxy connector and updater services)"; Bold = $false; Indent = $True}
   @{ Text = "- Microsoft Entra application proxy service trace"; Bold = $false; Indent = $True}
   @{ Text = "- Network Capture, information about the network configuration like IPCONFIG /ALL etc."; Bold = $false; Indent = $True}
   @{ Text = "- Extended Traces (WinHttp, Schannel, DCLoc, Kerberos/Ntlm)"; Bold = $false; Indent = $True}
   @{ Text = "- Eventlogs (System, Security, Application, Microsoft Entra application proxy related logs, CAPI)"; Bold = $false; Indent = $True}
   @{ Text = "- List of certificates in the certificate stores"; Bold = $false; Indent = $True}
   @{ Text = "- Group policy results"; Bold = $false; Indent = $True}
   @{ Text = "- Information about the patch level of the server"; Bold = $false; Indent = $True}
   @{ Text = "___"; Bold = $false; Indent = $false}
   @{ Text = "Note: The collected data ***may contain Personally Identifiable Information (PII)*** and/or sensitive data, such as (but not limited to) IP addresses, Device names, and User names." ; Color = "Red"; Console="Red" }
   @{ Text = "___"; Bold = $false; Indent = $false}
   @{ Text = "The script supports the following parameters:"; Bold = $false; Indent = $false}
   @{ Text = "***-Perfmon***: starts log collection for specific performance counters"; Bold = $false; Indent = $True}
   @{ Text = "***-ServiceTraceOn***: the service trace will be collected during the data collection. This restarts the service twice. Once at the beginning of the data collection and finally at the end!"; Bold = $false; Indent = $True}
   @{ Text = "***-JustOn***: just the service trace will be started. No data will be collected."; Bold = $false; Indent = $True}
   @{ Text = "***-JustOff***: just the service trace will be stopped. No data will be collected."; Bold = $false; Indent = $True}
   @{ Text = "***-FullSecLog***: collects the whole security log, otherwise only the security events recorded during the data collection + 5 minutes will be collected."; Bold = $false; Indent = $True}
   @{ Text = "***-GSA***: collects data for Global Secure Access - Private Access scenario."; Bold = $false; Indent = $True}
   @{ Text = "***-BPA***: best practice analyzer for the connector."; Bold = $false; Indent = $True}
   @{ Text = "***-Privacy***: displays the privacy information."; Bold = $false; Indent = $True}
   @{ Text = "___"; Bold = $false; Indent = $false}
   @{ Text = "Once the tracing and data collection has completed, the script will create a compressed file called COMPUTERNAME__MEAP_traces__DATEANDTIME.zip." ; Color = "Green"; Console = "Green"}
   @{ Text = "This file is not automatically sent to Microsoft. You can send it to Microsoft CSS using a secure workspace. The link is provided by your Support Engineer.`n" ; Color = "Green"; Console = "Green"}
   @{ Text = "If you have any concerns or would like to know more details about the data the script collects, please don't hesitate to contact us"; Color = "Red"; Console="Red" }
   @{ Text = "and don't start the data collection (or don't send the data to us).`n"; Color = "Red"; Console="Red" }
   @{ Text = "Microsoft Privacy Statement: https://privacy.microsoft.com/en-us/privacy"; Color = "Red"; Console="Red" }
   )

$ExitText = @(
  @{Text ="The script syntax shown below is provided to you according to the selections you made.`nYou can use this syntax to run the diagnostic script on other servers within your current deployment.`n"}
  @{Text ="If you need to change any of the options selected, please use the 'Back'-button and make the necessary adjustments.`n"}
  @{Text ="`nNote:"; Bold=$true}
  @{Text ="The destination folder specified in the script will be automatically created if it does not already exist."}
)

$ExitTextOn= @(
  @{Text ="The parameter JustON will enable service tracing for Connector and the script will restart the service."}
  @{Text ="`nThe logfile will be written to :"}
  @{Text= "$($global:logFilePath) `n" ; Bold=$true }
)

$ExitTextOff= @(
  @{Text ="The parameter JustOff will disable service tracing for Connector and the script will restart the service."}
  @{Text ="`nThe logfile should be located in :" }
  @{Text= "$($global:logFilePath) `n" ; Bold=$true }
)

function filepathvalidformat {
    param (
        $path
    )
    $filepathreg = '^(?:[a-zA-Z]:\\|\\\\[\d\D]|\.{1,2}\\)([^<>:"\\|?*]+\\)*[^<>:"\\|?*]*$'
    return [regex]::IsMatch($path, $filepathreg)
}

#region Folder Browser Dialog
function Show-FolderBrowserDialog {
    <#
    .SYNOPSIS
        WPF TreeView-based folder browser using System.IO.
        Works on Server Core where FolderBrowserDialog fails.
    #>
    param(
        [string]$InitialPath,
        [string]$DialogTitle    = 'Select Folder',
        [string]$Prompt         = 'Select a destination folder:',
        [string]$OkLabel        = 'OK',
        [string]$CancelLabel    = 'Cancel',
        [string]$NewFolderLabel = 'New Folder'
    )

    $fbXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="_TITLE_" Width="440" Height="400"
        WindowStartupLocation="CenterOwner" ShowInTaskbar="False"
        ResizeMode="CanResizeWithGrip" Background="#F3F3F3"
        FontFamily="Segoe UI" FontSize="13">
    <Window.Resources>
        <StreamGeometry x:Key="FolderIcon">M2,4 L2,18 L22,18 L22,7 L12,7 L10,4 Z</StreamGeometry>
        <Style x:Key="FBPrimaryButton" TargetType="Button">
            <Setter Property="Background" Value="#0078D4"/>
            <Setter Property="Foreground" Value="White"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}"
                                BorderThickness="0">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#106EBE"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#005A9E"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="border" Property="Background" Value="#CCE4F7"/>
                                <Setter Property="Foreground" Value="#99BFDF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style TargetType="TreeViewItem">
            <Style.Resources>
                <SolidColorBrush x:Key="{x:Static SystemColors.HighlightBrushKey}" Color="#CCE4F7"/>
                <SolidColorBrush x:Key="{x:Static SystemColors.HighlightTextBrushKey}" Color="#1A1A1A"/>
                <SolidColorBrush x:Key="{x:Static SystemColors.InactiveSelectionHighlightBrushKey}" Color="#E5E5E5"/>
                <SolidColorBrush x:Key="{x:Static SystemColors.InactiveSelectionHighlightTextBrushKey}" Color="#1A1A1A"/>
            </Style.Resources>
            <Setter Property="Padding" Value="2,1"/>
            <Setter Property="Margin" Value="0,1"/>
            <Setter Property="HeaderTemplate">
                <Setter.Value>
                    <DataTemplate>
                        <StackPanel Orientation="Horizontal">
                            <Path Data="{StaticResource FolderIcon}" Fill="#FFD75E" Stroke="#C4A63A"
                                  StrokeThickness="0.8" Width="18" Height="14" Stretch="Uniform"
                                  Margin="0,0,6,0" VerticalAlignment="Center"/>
                            <TextBlock Text="{Binding}" VerticalAlignment="Center"/>
                        </StackPanel>
                    </DataTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>
    <Grid Margin="12">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <TextBlock x:Name="FBPrompt" Grid.Row="0" Text="_PROMPT_" FontWeight="SemiBold"
                   Foreground="#1A1A1A" Margin="0,0,0,8"/>
        <Border Grid.Row="1" Background="White" CornerRadius="4"
                BorderBrush="#E1E1E1" BorderThickness="1" Margin="0,0,0,8">
            <TreeView x:Name="FolderTree" Background="Transparent"
                      BorderThickness="0" Padding="4"/>
        </Border>
        <DockPanel Grid.Row="2">
            <Button x:Name="NewFolderBtn" Content="_NEWFOLDER_" Height="30" FontSize="13"
                    Padding="12,5" Background="White" BorderBrush="#E1E1E1" IsEnabled="False"
                    DockPanel.Dock="Left"/>
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                <Button x:Name="OkBtn" Content="_OK_" Width="90" Height="30" Margin="0,0,8,0"
                        IsEnabled="False" Style="{StaticResource FBPrimaryButton}"/>
                <Button x:Name="CancelBtn" Content="_CANCEL_" Width="90" Height="30" FontSize="13"
                        Background="White" BorderBrush="#E1E1E1"/>
            </StackPanel>
        </DockPanel>
    </Grid>
</Window>
"@

    # Replace placeholders with localised text (avoids XAML-escaping issues)
    $fbXaml = $fbXaml -replace '_TITLE_',     [System.Security.SecurityElement]::Escape($DialogTitle)
    $fbXaml = $fbXaml -replace '_PROMPT_',    [System.Security.SecurityElement]::Escape($Prompt)
    $fbXaml = $fbXaml -replace '_OK_',        [System.Security.SecurityElement]::Escape($OkLabel)
    $fbXaml = $fbXaml -replace '_CANCEL_',    [System.Security.SecurityElement]::Escape($CancelLabel)
    $fbXaml = $fbXaml -replace '_NEWFOLDER_', [System.Security.SecurityElement]::Escape($NewFolderLabel)

    $reader = [System.Xml.XmlReader]::Create([System.IO.StringReader]::new($fbXaml))
    $fbWindow = [System.Windows.Markup.XamlReader]::Load($reader)
    $reader.Close()

    $tree         = $fbWindow.FindName("FolderTree")
    $okBtn        = $fbWindow.FindName("OkBtn")
    $cancelBtn    = $fbWindow.FindName("CancelBtn")
    $newFolderBtn = $fbWindow.FindName("NewFolderBtn")

    $script:fbResult       = $null
    $script:fbCommitRename = $null
    $script:fbRenameTB     = $null

    function New-FolderNode([string]$folderPath, [string]$displayName) {
        $node = New-Object System.Windows.Controls.TreeViewItem
        $node.Header = $displayName
        $node.Tag    = $folderPath
        $dummy = New-Object System.Windows.Controls.TreeViewItem
        $dummy.Visibility = [System.Windows.Visibility]::Collapsed
        [void]$node.Items.Add($dummy)
        return $node
    }

    foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
        if ($drv.IsReady) {
            $label = if ($drv.VolumeLabel) {
                "$($drv.Name.TrimEnd('\\'))  [$($drv.VolumeLabel)]"
            } else { $drv.Name.TrimEnd('\\') }
            [void]$tree.Items.Add((New-FolderNode $drv.Name $label))
        }
    }

    $tree.AddHandler(
        [System.Windows.Controls.TreeViewItem]::ExpandedEvent,
        [System.Windows.RoutedEventHandler]{
            param($sender, $e)
            $item = $e.OriginalSource
            if ($item -isnot [System.Windows.Controls.TreeViewItem]) { return }
            if ($item.Items.Count -eq 1 -and
                $item.Items[0] -is [System.Windows.Controls.TreeViewItem] -and
                $item.Items[0].Visibility -eq [System.Windows.Visibility]::Collapsed) {

                $item.Items.Clear()
                try {
                    foreach ($dir in [System.IO.Directory]::GetDirectories($item.Tag)) {
                        $attr = [System.IO.File]::GetAttributes($dir)
                        if ($attr -band [System.IO.FileAttributes]::Hidden)   { continue }
                        if ($attr -band [System.IO.FileAttributes]::System)   { continue }
                        $name = [System.IO.Path]::GetFileName($dir)
                        [void]$item.Items.Add((New-FolderNode $dir $name))
                    }
                } catch { }
            }
        }
    )

    $tree.Add_SelectedItemChanged({
        param($sender, $e)
        # Commit any in-progress rename before switching selection
        if ($script:fbCommitRename) { & $script:fbCommitRename }
        $sel = $e.NewValue
        if ($sel -is [System.Windows.Controls.TreeViewItem] -and $sel.Tag) {
            $script:fbSelectedPath  = $sel.Tag
            $okBtn.IsEnabled        = $true
            $newFolderBtn.IsEnabled = $true
        }
    })

    # --- New Folder ---
    $newFolderBtn.Add_Click({
        $parentItem = $tree.SelectedItem
        if (-not $parentItem -or -not $parentItem.Tag) { return }
        $parentPath = $parentItem.Tag

        # Determine a unique default name
        $baseName = 'New Folder'
        $newName  = $baseName
        $counter  = 2
        while (Test-Path (Join-Path $parentPath $newName)) {
            $newName = "$baseName ($counter)"
            $counter++
        }
        $newPath = Join-Path $parentPath $newName

        try {
            [void](New-Item -Path $newPath -ItemType Directory -ErrorAction Stop)
        } catch {
            [System.Windows.MessageBox]::Show(
                $_.Exception.Message, 'Error',
                [System.Windows.MessageBoxButton]::OK,
                [System.Windows.MessageBoxImage]::Error) | Out-Null
            return
        }

        # Ensure parent node children are loaded (expand it)
        $parentItem.IsExpanded = $true
        # Force re-population if the dummy placeholder was already cleared
        $exists = $false
        foreach ($child in $parentItem.Items) {
            if ($child.Tag -eq $newPath) { $exists = $true; break }
        }
        if (-not $exists) {
            $newNode = New-FolderNode $newPath $newName
            [void]$parentItem.Items.Add($newNode)
        } else {
            $newNode = $parentItem.Items | Where-Object { $_.Tag -eq $newPath } | Select-Object -First 1
        }

        # Select the new folder and put it into rename/edit mode
        $newNode.IsSelected = $true
        $newNode.BringIntoView()
        $script:fbSelectedPath = $newPath

        # Inline rename via a TextBox overlay
        $script:fbRenameNode       = $newNode
        $script:fbRenameOrigHeader = $newNode.HeaderTemplate
        $script:fbRenameParentPath = $parentPath
        $script:fbRenameOrigName   = $newName
        $script:fbRenameOrigPath   = $newPath

        $newNode.HeaderTemplate = $null
        $script:fbRenameTB = New-Object System.Windows.Controls.TextBox
        $script:fbRenameTB.Text = $newName
        $script:fbRenameTB.SelectAll()
        $script:fbRenameTB.MinWidth = 120
        $newNode.Header = $script:fbRenameTB
        $script:fbRenameTB.Focus() | Out-Null

        $script:fbCommitRename = {
            if ($null -eq $script:fbRenameTB) { return }
            $finalName = $script:fbRenameTB.Text.Trim()
            if (-not $finalName -or $finalName -match '[\\/:*?"<>|]') {
                $finalName = $script:fbRenameOrigName
            }
            $finalPath = Join-Path $script:fbRenameParentPath $finalName
            if ($finalPath -ne $script:fbRenameOrigPath -and (Test-Path $script:fbRenameOrigPath)) {
                try {
                    Rename-Item -Path $script:fbRenameOrigPath -NewName $finalName -ErrorAction Stop
                } catch {
                    $finalName = $script:fbRenameOrigName
                    $finalPath = $script:fbRenameOrigPath
                }
            }
            $script:fbRenameNode.HeaderTemplate = $script:fbRenameOrigHeader
            $script:fbRenameNode.Header = $finalName
            $script:fbRenameNode.Tag    = $finalPath
            $script:fbSelectedPath      = $finalPath
            $script:fbRenameTB          = $null
            $script:fbCommitRename      = $null
        }

        $script:fbRenameTB.Add_KeyDown({
            param($s, $ev)
            if ($ev.Key -eq [System.Windows.Input.Key]::Return) {
                & $script:fbCommitRename
                $ev.Handled = $true
            } elseif ($ev.Key -eq [System.Windows.Input.Key]::Escape) {
                $script:fbRenameTB.Text = $script:fbRenameOrigName
                & $script:fbCommitRename
                $ev.Handled = $true
            }
        })
        $script:fbRenameTB.Add_LostFocus({ & $script:fbCommitRename })
    })

    $okBtn.Add_Click({
        # Commit any in-progress rename before closing
        if ($script:fbCommitRename) { & $script:fbCommitRename }
        $script:fbResult = $script:fbSelectedPath
        $fbWindow.DialogResult = $true
    })
    $cancelBtn.Add_Click({
        $fbWindow.DialogResult = $false
    })

    if ($InitialPath -and (Test-Path $InitialPath -PathType Container)) {
        $script:fbSelectedPath = $InitialPath
        $okBtn.IsEnabled       = $true
    }

    $fbWindow.Owner = $Window
    $result = $fbWindow.ShowDialog()
    if ($result) { return $script:fbResult } else { return $null }
}
#endregion

#region Hyperlink Helper
function New-ClickableHyperlink {
    param(
        [Parameter(Mandatory)][string]$Url,
        [string]$DisplayText
    )
    if ([string]::IsNullOrEmpty($DisplayText)) { $DisplayText = $Url }
    $run = New-Object System.Windows.Documents.Run($DisplayText)
    $hyperlink = New-Object System.Windows.Documents.Hyperlink($run)
    $hyperlink.NavigateUri = [Uri]$Url
    $hyperlink.Foreground  = [System.Windows.Media.Brushes]::Blue
    $hyperlink.Add_RequestNavigate({
        param($s, $e)
        Start-Process $e.Uri.AbsoluteUri
        $e.Handled = $true
    })
    return $hyperlink
}

function Add-TextBlockInlines {
    <#
    .SYNOPSIS
        Adds Run/Hyperlink inlines to a TextBlock, supporting:
        - URLs              → clickable Hyperlinks
        - ***text***        → Bold + Italic
        - **text**          → Bold
        - *text*            → Italic
        The -Bold switch sets the baseline weight for the entire part.
    #>
    param(
        [Parameter(Mandatory)][System.Windows.Controls.TextBlock]$TextBlock,
        [Parameter(Mandatory)][string]$Text,
        [switch]$Bold,
        [string]$Color
    )

    # Resolve colour brush once (if supplied)
    $colorBrush = $null
    if ($Color) {
        try {
            $wpfColor = [System.Windows.Media.ColorConverter]::ConvertFromString($Color)
            $colorBrush = New-Object System.Windows.Media.SolidColorBrush($wpfColor)
        } catch { <# ignore invalid colour names #> }
    }

    # Helper: emit Runs for a text fragment, applying *-based formatting + optional underline
    $emitRuns = {
        param([string]$fragment, [bool]$isBold, [bool]$isUnderline)
        # Split on  ***bold+italic***  **bold**  *italic*
        $parts = [regex]::Split($fragment, '(\*{1,3})(.+?)\1')
        $idx = 0
        while ($idx -lt $parts.Count) {
            if ($idx + 2 -lt $parts.Count -and $parts[$idx + 1] -match '^\*{1,3}$') {
                # plain text before the marker
                if ($parts[$idx].Length -gt 0) {
                    $run = New-Object System.Windows.Documents.Run($parts[$idx])
                    if ($isBold) { $run.FontWeight = [System.Windows.FontWeights]::Bold }
                    if ($isUnderline) { $run.TextDecorations = [System.Windows.TextDecorations]::Underline }
                    if ($colorBrush) { $run.Foreground = $colorBrush }
                    [void]$TextBlock.Inlines.Add($run)
                }
                # formatted content
                $marker  = $parts[$idx + 1]
                $content = $parts[$idx + 2]
                $run = New-Object System.Windows.Documents.Run($content)
                if ($isUnderline) { $run.TextDecorations = [System.Windows.TextDecorations]::Underline }
                switch ($marker.Length) {
                    3 { $run.FontWeight = [System.Windows.FontWeights]::Bold
                        $run.FontStyle  = [System.Windows.FontStyles]::Italic }
                    2 { $run.FontWeight = [System.Windows.FontWeights]::Bold }
                    1 { $run.FontStyle  = [System.Windows.FontStyles]::Italic
                        if ($isBold) { $run.FontWeight = [System.Windows.FontWeights]::Bold } }
                }
                if ($colorBrush) { $run.Foreground = $colorBrush }
                [void]$TextBlock.Inlines.Add($run)
                $idx += 3
            }
            else {
                if ($parts[$idx].Length -gt 0) {
                    $run = New-Object System.Windows.Documents.Run($parts[$idx])
                    if ($isBold) { $run.FontWeight = [System.Windows.FontWeights]::Bold }
                    if ($isUnderline) { $run.TextDecorations = [System.Windows.TextDecorations]::Underline }
                    if ($colorBrush) { $run.Foreground = $colorBrush }
                    [void]$TextBlock.Inlines.Add($run)
                }
                $idx++
            }
        }
    }

    # Step 1: split on URLs
    $urlSegments = [regex]::Split($Text, '(https?://[^\s]+)')
    foreach ($seg in $urlSegments) {
        if ($seg -match '^https?://') {
            [void]$TextBlock.Inlines.Add((New-ClickableHyperlink -Url $seg))
        }
        elseif ($seg.Length -gt 0) {
            # Step 2: split on _underline_ (outer layer — content may contain * markup)
            $uParts = [regex]::Split($seg, '(?<!\w)_(.+?)_(?!\w)')
            # produces: [plain, underlinedContent, plain, underlinedContent, ...]
            for ($u = 0; $u -lt $uParts.Count; $u++) {
                if ($uParts[$u].Length -eq 0) { continue }
                $isUnderline = ($u % 2 -eq 1)
                & $emitRuns $uParts[$u] $Bold.IsPresent $isUnderline
            }
        }
    }
}

function Build-TextBlockPanel {

    param(
        [Parameter(Mandatory)][System.Windows.Controls.StackPanel]$Panel,
        [Parameter(Mandatory)][array]$Parts
    )
    $Panel.Children.Clear()

    # --- Detect header block (leading Bold parts) ---
    $headerCount = 0
    foreach ($p in $Parts) { if ($p.Bold) { $headerCount++ } else { break } }

    if ($headerCount -ge 2) {
        # Title + subtitle in one TextBlock
        $headerBlock = New-Object System.Windows.Controls.TextBlock
        $headerBlock.TextWrapping = [System.Windows.TextWrapping]::Wrap
        $titleRun = New-Object System.Windows.Documents.Run($Parts[0].Text)
        $titleRun.FontWeight = [System.Windows.FontWeights]::Bold
        $titleRun.FontSize = 15
        [void]$headerBlock.Inlines.Add($titleRun)
        for ($h = 1; $h -lt $headerCount; $h++) {
            [void]$headerBlock.Inlines.Add((New-Object System.Windows.Documents.LineBreak))
            $subRun = New-Object System.Windows.Documents.Run($Parts[$h].Text)
            $subRun.FontWeight = [System.Windows.FontWeights]::Bold
            [void]$headerBlock.Inlines.Add($subRun)
        }
        [void]$Panel.Children.Add($headerBlock)

        # Separator line
        $sep = New-Object System.Windows.Controls.Border
        $sep.Height = 1
        $sep.Background = New-Object System.Windows.Media.SolidColorBrush(
            [System.Windows.Media.Color]::FromRgb(0xE1, 0xE1, 0xE1))
        $sep.Margin = [System.Windows.Thickness]::new(0, 10, 0, 6)
        [void]$Panel.Children.Add($sep)

        $startIndex = $headerCount
    }
    else {
        $startIndex = 0
    }

    # --- Body parts ---
    for ($i = $startIndex; $i -lt $Parts.Count; $i++) {
        $part = $Parts[$i]

        # Horizontal rule: text is exactly three (or more) underscores
        if ($part.Text -match '^\s*_{3,}\s*$') {
            $hr = New-Object System.Windows.Controls.Border
            $hr.Height = 1
            $hr.Background = New-Object System.Windows.Media.SolidColorBrush(
                [System.Windows.Media.Color]::FromRgb(0xE1, 0xE1, 0xE1))
            $hr.Margin = [System.Windows.Thickness]::new(0, 10, 0, 6)
            [void]$Panel.Children.Add($hr)
            continue
        }

        $numMatch = [regex]::Match($part.Text, '^(\d+\.)\s+')

        if ($part.Indent -and $numMatch.Success) {
            # Numbered item with hanging indent
            $grid = New-Object System.Windows.Controls.Grid
            $col0 = New-Object System.Windows.Controls.ColumnDefinition
            $col0.Width          = [System.Windows.GridLength]::Auto
            $col0.SharedSizeGroup = "BulletNum"
            $col1 = New-Object System.Windows.Controls.ColumnDefinition
            $col1.Width = [System.Windows.GridLength]::new(1, [System.Windows.GridUnitType]::Star)
            [void]$grid.ColumnDefinitions.Add($col0)
            [void]$grid.ColumnDefinitions.Add($col1)
            $grid.Margin = [System.Windows.Thickness]::new(0, 8, 0, 0)

            $numBlock = New-Object System.Windows.Controls.TextBlock
            $numBlock.Text   = $numMatch.Groups[1].Value
            $numBlock.Margin = [System.Windows.Thickness]::new(0, 0, 8, 0)
            [System.Windows.Controls.Grid]::SetColumn($numBlock, 0)
            [void]$grid.Children.Add($numBlock)

            $textBlock = New-Object System.Windows.Controls.TextBlock
            $textBlock.TextWrapping = [System.Windows.TextWrapping]::Wrap
            Add-TextBlockInlines -TextBlock $textBlock -Text $part.Text.Substring($numMatch.Length) -Bold:$part.Bold -Color $part.Color
            [System.Windows.Controls.Grid]::SetColumn($textBlock, 1)
            [void]$grid.Children.Add($textBlock)

            [void]$Panel.Children.Add($grid)
        }
        elseif ($part.Indent) {
            # Indented continuation (no number)
            $grid = New-Object System.Windows.Controls.Grid
            $col0 = New-Object System.Windows.Controls.ColumnDefinition
            $col0.Width          = [System.Windows.GridLength]::Auto
            $col0.SharedSizeGroup = "BulletNum"
            $col1 = New-Object System.Windows.Controls.ColumnDefinition
            $col1.Width = [System.Windows.GridLength]::new(1, [System.Windows.GridUnitType]::Star)
            [void]$grid.ColumnDefinitions.Add($col0)
            [void]$grid.ColumnDefinitions.Add($col1)
            $grid.Margin = [System.Windows.Thickness]::new(0, 8, 0, 0)

            $spacer = New-Object System.Windows.Controls.TextBlock
            $spacer.Margin = [System.Windows.Thickness]::new(0, 0, 8, 0)
            [System.Windows.Controls.Grid]::SetColumn($spacer, 0)
            [void]$grid.Children.Add($spacer)

            $tb = New-Object System.Windows.Controls.TextBlock
            $tb.TextWrapping = [System.Windows.TextWrapping]::Wrap
            Add-TextBlockInlines -TextBlock $tb -Text $part.Text -Bold:$part.Bold -Color $part.Color
            [System.Windows.Controls.Grid]::SetColumn($tb, 1)
            [void]$grid.Children.Add($tb)

            [void]$Panel.Children.Add($grid)
        }
        else {
            # Regular paragraph
            $tb = New-Object System.Windows.Controls.TextBlock
            $tb.TextWrapping = [System.Windows.TextWrapping]::Wrap
            $tb.Margin = [System.Windows.Thickness]::new(0, 8, 0, 0)
            Add-TextBlockInlines -TextBlock $tb -Text $part.Text -Bold:$part.Bold -Color $part.Color
            [void]$Panel.Children.Add($tb)
        }
    }
}
function Build-ExitPanel {
    param(
        [Parameter(Mandatory)][System.Windows.Controls.StackPanel]$Panel,
        [Parameter(Mandatory)][array]$Parts,
        [string]$ScriptSyntax
    )
    $Panel.Children.Clear()

    foreach ($part in $Parts) {
        $tb = New-Object System.Windows.Controls.TextBlock
        $tb.TextWrapping = [System.Windows.TextWrapping]::Wrap
        $tb.Margin = [System.Windows.Thickness]::new(0, 4, 0, 0)

        $isBold = [bool]$part.Bold
        Add-TextBlockInlines -TextBlock $tb -Text $part.Text -Bold:$isBold -Color $part.Color
        [void]$Panel.Children.Add($tb)
    }

    if ($ScriptSyntax) {
        $scriptBlock = New-Object System.Windows.Controls.TextBlock
        $scriptBlock.TextWrapping = [System.Windows.TextWrapping]::Wrap
        $scriptBlock.Margin = [System.Windows.Thickness]::new(0, 10, 0, 0)
        $scriptBlock.FontWeight = [System.Windows.FontWeights]::Bold
        $scriptBlock.FontSize = 14
        $scriptBlock.Text = $ScriptSyntax
        [void]$Panel.Children.Add($scriptBlock)
    }
}
#endregion

function ScriptBuilder
{
    $switches = @()

    if ($TargetFolder.Text){$switches += [String]::Format('-PATH "{0}"',$TargetFolder.Text)}
    if ($cBPA.IsChecked) { $switches += "-BPA" }
    if ($cGSA.IsChecked) { $switches += "-GSA" }
    if ($cSvcTrcOn.IsChecked) { $switches += "-ServiceTraceOn" }
    if ($cperf.IsChecked) { $switches += "-Perfmon" }
    if ($cJustON.IsChecked) { $switches += "-JustOn" }
    if ($cJustOff.IsChecked) { $switches += "-JustOff" }
    if ($cFSL.IsChecked) { $switches += "-FullSecLog" }

    $switchString = $switches -join ' '
    $script = [string]::Format("`n`tMEPNCv{0}.ps1 {1}",$ScriptVersion, $switchString)
    return $script
}

Function RunDialog {

$justOnOrOff = if(!(QueryCurrentConfig)){ "JustON" } else { "JustOff" }
$justOnLabel = if ($justOnOrOff -eq "JustON") { "JustON" } else { "JustOff" }

[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Microsoft Entra private network connector Data Collector Script"
        Width="860" Height="700"
        WindowStartupLocation="CenterScreen"
        ResizeMode="NoResize"
        Background="#F3F3F3">

    <Window.Resources>
        <SolidColorBrush x:Key="AccentBrush" Color="#0078D4"/>
        <SolidColorBrush x:Key="AccentHoverBrush" Color="#106EBE"/>
        <SolidColorBrush x:Key="AccentPressedBrush" Color="#005A9E"/>
        <SolidColorBrush x:Key="CardBrush" Color="#ffffff"/>
        <SolidColorBrush x:Key="BorderBrush" Color="#E1E1E1"/>
        <SolidColorBrush x:Key="SubtleBrush" Color="#f9f9f9"/>
        <SolidColorBrush x:Key="TextPrimary" Color="#1A1A1A"/>
        <SolidColorBrush x:Key="TextSecondary" Color="#616161"/>
        <SolidColorBrush x:Key="DisabledText" Color="#A0A0A0"/>
        <FontFamily x:Key="AppFont">Segoe UI</FontFamily>

        <!-- Modern GroupBox Style -->
        <Style x:Key="ModernGroupBox" TargetType="GroupBox">
            <Setter Property="Margin" Value="0,4,0,0"/>
            <Setter Property="Padding" Value="10,4,10,6"/>
            <Setter Property="BorderBrush" Value="{StaticResource BorderBrush}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Background" Value="{StaticResource CardBrush}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="GroupBox">
                        <Grid>
                            <Grid.RowDefinitions>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="*"/>
                            </Grid.RowDefinitions>
                            <Border Grid.Row="0" Background="{StaticResource SubtleBrush}"
                                    BorderBrush="{StaticResource BorderBrush}" BorderThickness="1,1,1,0"
                                    CornerRadius="6,6,0,0" Padding="12,5">
                                <ContentPresenter ContentSource="Header"
                                    TextBlock.FontWeight="SemiBold" TextBlock.FontSize="13"
                                    TextBlock.Foreground="{StaticResource TextPrimary}"/>
                            </Border>
                            <Border Grid.Row="1" Background="{StaticResource CardBrush}"
                                    BorderBrush="{StaticResource BorderBrush}" BorderThickness="1,0,1,1"
                                    CornerRadius="0,0,6,6" Padding="{TemplateBinding Padding}">
                                <ContentPresenter/>
                            </Border>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Modern CheckBox Style -->
        <Style TargetType="CheckBox">
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{StaticResource AppFont}"/>
            <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
            <Setter Property="Margin" Value="0,4,20,4"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Style.Triggers>
                <Trigger Property="IsEnabled" Value="False">
                    <Setter Property="Foreground" Value="{StaticResource DisabledText}"/>
                </Trigger>
            </Style.Triggers>
        </Style>

        <!-- Primary Button Style -->
        <Style x:Key="PrimaryButton" TargetType="Button">
            <Setter Property="Background" Value="{StaticResource AccentBrush}"/>
            <Setter Property="Foreground" Value="White"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{StaticResource AppFont}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="MinWidth" Value="100"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}"
                                BorderThickness="0">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="{StaticResource AccentHoverBrush}"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="{StaticResource AccentPressedBrush}"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="border" Property="Background" Value="#CCE4F7"/>
                                <Setter Property="Foreground" Value="#99BFDF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Secondary Button Style -->
        <Style x:Key="SecondaryButton" TargetType="Button">
            <Setter Property="Background" Value="{StaticResource CardBrush}"/>
            <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{StaticResource AppFont}"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="MinWidth" Value="100"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="BorderBrush" Value="{StaticResource BorderBrush}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                BorderBrush="{TemplateBinding BorderBrush}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#E8E8E8"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#D0D0D0"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Modern TextBox Style -->
        <Style TargetType="TextBox">
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{StaticResource AppFont}"/>
            <Setter Property="Padding" Value="10,5"/>
            <Setter Property="BorderBrush" Value="{StaticResource BorderBrush}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Background" Value="White"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TextBox">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="4">
                            <ScrollViewer x:Name="PART_ContentHost" Margin="0"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="BorderBrush" Value="#ABABAB"/>
                            </Trigger>
                            <Trigger Property="IsFocused" Value="True">
                                <Setter TargetName="border" Property="BorderBrush" Value="{StaticResource AccentBrush}"/>
                                <Setter TargetName="border" Property="BorderThickness" Value="2"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>

    <Grid Margin="16">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- Title Bar -->
        <StackPanel Grid.Row="0" Margin="0,0,0,8">
            <TextBlock FontWeight="Bold" FontFamily="{StaticResource AppFont}" Foreground="{StaticResource AccentBrush}">
                <Run Text="MEAP Data Collector" FontSize="20"/>
                <Run x:Name="VersionRun" Text=" v$ScriptVersion" FontSize="13" Cursor="Hand"/>
            </TextBlock>
            <Rectangle x:Name="AccentBar" Height="2" Fill="{StaticResource AccentBrush}" Margin="0,6,0,0"
                       HorizontalAlignment="Left" Width="50" RadiusX="1" RadiusY="1"/>
            <TextBlock x:Name="EggText" Margin="0,4,0,0" FontSize="11" FontStyle="Italic"
                       Foreground="{StaticResource AccentBrush}" Visibility="Collapsed"
                       Text="Crafted with care by mudeeb, arpadg &amp; chweisse - happy troubleshooting!"/>
        </StackPanel>

        <!-- Description Area -->
        <Border Grid.Row="1" Background="White" CornerRadius="6"
                BorderBrush="{StaticResource BorderBrush}" BorderThickness="1"
                Margin="0,0,0,4">
            <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="16,12">
                <StackPanel x:Name="DescriptionPanel" Grid.IsSharedSizeScope="True"
                            TextBlock.FontSize="13" TextBlock.FontFamily="{StaticResource AppFont}"
                            TextBlock.Foreground="{StaticResource TextPrimary}" TextBlock.LineHeight="20"/>
            </ScrollViewer>
        </Border>

        <!-- Scenario Group -->
        <GroupBox Grid.Row="2" Header="Scenario" Style="{StaticResource ModernGroupBox}">
            <Canvas Height="22" Margin="0,2,0,0">
                <CheckBox x:Name="cTrace" Content="Tracing" Canvas.Left="0" Canvas.Top="2"/>
                <CheckBox x:Name="cGSA" Content="GSA" Canvas.Left="180" Canvas.Top="2"/>
                <CheckBox x:Name="cBPA" Content="BPA" Canvas.Left="360" Canvas.Top="2"/>
                <CheckBox x:Name="cJustOnOff" Canvas.Left="540" Canvas.Top="2"/>
            </Canvas>
        </GroupBox>

        <!-- Options Group -->
        <GroupBox Grid.Row="3" Header="Options" Style="{StaticResource ModernGroupBox}">
            <Canvas Height="22" Margin="0,2,0,0">
                <CheckBox x:Name="cSvcTrcOn" Content="with ServiceTrace" IsEnabled="False" Canvas.Left="0" Canvas.Top="2"/>
                <CheckBox x:Name="cFSL" Content="with FullSecLog" IsEnabled="False" Canvas.Left="180" Canvas.Top="2"/>
                <CheckBox x:Name="cperf" Content="with PerformanceCounters" IsEnabled="False" Canvas.Left="360" Canvas.Top="2"/>
            </Canvas>
        </GroupBox>

        <!-- Destination Folder -->
        <GroupBox Grid.Row="4" Style="{StaticResource ModernGroupBox}"
                  Header="Destination Folder">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <TextBox x:Name="TargetFolder" Grid.Column="0" Margin="0,4,8,0"
                         IsEnabled="False" VerticalContentAlignment="Center"/>
                <Button x:Name="SelFolder" Grid.Column="1" Content="Browse..."
                        Style="{StaticResource SecondaryButton}" Margin="0,4,0,0"
                        IsEnabled="False" MinWidth="90" Padding="16,5"/>
            </Grid>
        </GroupBox>

        <!-- Action Buttons -->
        <StackPanel Grid.Row="5" Orientation="Horizontal" HorizontalAlignment="Right"
                    Margin="0,12,0,0">
            <Button x:Name="Nextbtn" Content="Next" Style="{StaticResource PrimaryButton}"
                    IsEnabled="False" Margin="0,0,10,0" Visibility="Visible"/>
            <Button x:Name="prevbtn" Content="Back" Style="{StaticResource SecondaryButton}"
                    Visibility="Collapsed" Margin="0,0,10,0"/>
            <Button x:Name="Okbtn" Content="OK" Style="{StaticResource PrimaryButton}"
                    IsEnabled="False" Visibility="Collapsed" Margin="0,0,10,0"/>
            <Button x:Name="cnlbtn" Content="Cancel" Style="{StaticResource SecondaryButton}"/>
        </StackPanel>
    </Grid>
</Window>
"@

# Parse XAML
$reader = New-Object System.Xml.XmlNodeReader $xaml
$Window = [Windows.Markup.XamlReader]::Load($reader)

# Get named controls
$DescriptionPanel  = $Window.FindName("DescriptionPanel")
$cTrace            = $Window.FindName("cTrace")
$cGSA              = $Window.FindName("cGSA")
$cBPA              = $Window.FindName("cBPA")
$cJustOnOff        = $Window.FindName("cJustOnOff")
$cSvcTrcOn         = $Window.FindName("cSvcTrcOn")
$cFSL              = $Window.FindName("cFSL")
$cperf             = $Window.FindName("cperf")
$TargetFolder      = $Window.FindName("TargetFolder")
$SelFolder         = $Window.FindName("SelFolder")
$Nextbtn           = $Window.FindName("Nextbtn")
$prevbtn           = $Window.FindName("prevbtn")
$Okbtn             = $Window.FindName("Okbtn")
$cnlbtn            = $Window.FindName("cnlbtn")

# Set dynamic JustOn/JustOff label
$cJustOnOff.Content = $justOnLabel

# Alias the JustOn/JustOff checkbox for use in ScriptBuilder and result mapping
if ($justOnOrOff -eq "JustON") {
    Set-Variable -Name cJustON -Value $cJustOnOff -Force
    Set-Variable -Name cJustOff -Value (New-Object System.Windows.Controls.CheckBox) -Force
} else {
    Set-Variable -Name cJustOff -Value $cJustOnOff -Force
    Set-Variable -Name cJustON -Value (New-Object System.Windows.Controls.CheckBox) -Force
}

# Build the description panel with formatted text
Build-TextBlockPanel -Panel $DescriptionPanel -Parts $ToolDescription

# ---- Helper functions for checkbox state control ----
function JustOnOffCtrl {
  param ([string]$state)
  switch ($state) {
      "on"  { $cJustOnOff.IsEnabled = $true }
      "off" { $cJustOnOff.IsEnabled = $false }
  }
}

function SrvTrcCtrl {
  param ([string]$state)
  switch ($state) {
      "on"  { $cSvcTrcOn.IsEnabled = $true }
      "off" { $cSvcTrcOn.IsEnabled = $false; $cSvcTrcOn.IsChecked = $false }
  }
}

function FslCtrl {
  param ([string]$state)
  switch ($state) {
      "on"  { $cFSL.IsEnabled = $true }
      "off" { $cFSL.IsEnabled = $false; $cFSL.IsChecked = $false }
  }
}

function PerfCtrl {
  param ([string]$state)
  switch ($state) {
      "on"  { $cperf.IsEnabled = $true }
      "off" { $cperf.IsEnabled = $false; $cperf.IsChecked = $false }
  }
}

# ---- Scenario checkbox event handlers ----
$cTrace.Add_Checked({
    SrvTrcCtrl on
    FslCtrl on
    PerfCtrl on
    $cGSA.IsEnabled = $false
    $cBPA.IsEnabled = $false
    JustOnOffCtrl off
    $TargetFolder.IsEnabled = $true; $SelFolder.IsEnabled = $true
})
$cTrace.Add_Unchecked({
    SrvTrcCtrl off
    FslCtrl off
    PerfCtrl off
    $cGSA.IsEnabled = $true
    $cBPA.IsEnabled = $true
    JustOnOffCtrl on
    $TargetFolder.IsEnabled = $false; $TargetFolder.Text = ""
    $SelFolder.IsEnabled = $false
})

$cBPA.Add_Checked({
    $cTrace.IsEnabled = $false
    $cGSA.IsEnabled = $false
    JustOnOffCtrl off
    $TargetFolder.IsEnabled = $false; $TargetFolder.Text = ""
    $SelFolder.IsEnabled = $false
    $Nextbtn.IsEnabled = $true
})
$cBPA.Add_Unchecked({
    $cTrace.IsEnabled = $true
    $cGSA.IsEnabled = $true
    JustOnOffCtrl on
    $TargetFolder.IsEnabled = $false; $TargetFolder.Text = ""
    $Nextbtn.IsEnabled = $false
    $SelFolder.IsEnabled = $false
})

$cGSA.Add_Checked({
    $cSvcTrcOn.IsChecked = $true
    FslCtrl on
    PerfCtrl on
    $cTrace.IsEnabled = $false
    $cBPA.IsEnabled = $false
    JustOnOffCtrl off
    $TargetFolder.IsEnabled = $true; $SelFolder.IsEnabled = $true
})
$cGSA.Add_Unchecked({
    SrvTrcCtrl off
    FslCtrl off
    PerfCtrl off
    $cTrace.IsEnabled = $true
    $cBPA.IsEnabled = $true
    JustOnOffCtrl on
    $TargetFolder.IsEnabled = $false; $TargetFolder.Text = ""
    $SelFolder.IsEnabled = $false
})

$cJustOnOff.Add_Checked({
    $cTrace.IsEnabled = $false
    $cBPA.IsEnabled = $false
    $cGSA.IsEnabled = $false
    $Nextbtn.IsEnabled = $true
})
$cJustOnOff.Add_Unchecked({
    $cTrace.IsEnabled = $true
    $cBPA.IsEnabled = $true
    $cGSA.IsEnabled = $true
    $Nextbtn.IsEnabled = $false
})

# ---- UX State management for Next/Back navigation ----
$states = @{}

function GetUXStates {
  $states.cTrace = @{ IsChecked = $cTrace.IsChecked; IsEnabled = $cTrace.IsEnabled }
  $states.cGSA   = @{ IsChecked = $cGSA.IsChecked;  IsEnabled = $cGSA.IsEnabled }
  $states.cBPA   = @{ IsChecked = $cBPA.IsChecked;  IsEnabled = $cBPA.IsEnabled }
  $states.cSvcTrcOn = @{ IsChecked = $cSvcTrcOn.IsChecked; IsEnabled = $cSvcTrcOn.IsEnabled }
  $states.cFSL   = @{ IsChecked = $cFSL.IsChecked;  IsEnabled = $cFSL.IsEnabled }
  $states.cperf  = @{ IsChecked = $cperf.IsChecked; IsEnabled = $cperf.IsEnabled }
  $states.TargetFolder = @{ IsEnabled = $TargetFolder.IsEnabled }
  $states.SelFolder = @{ IsEnabled = $SelFolder.IsEnabled }
  $states.cJustOnOff = @{ IsChecked = $cJustOnOff.IsChecked; IsEnabled = $cJustOnOff.IsEnabled }

  # Disable all controls while on the exit/summary page
  $cTrace.IsEnabled = $false; $cBPA.IsEnabled = $false; $cGSA.IsEnabled = $false
  $cSvcTrcOn.IsEnabled = $false; $cFSL.IsEnabled = $false; $cperf.IsEnabled = $false
  $SelFolder.IsEnabled = $false; $TargetFolder.IsEnabled = $false
  $cJustOnOff.IsEnabled = $false
}

function SetUXStates {
  if ($states.cTrace)    { $cTrace.IsChecked = $states.cTrace.IsChecked;     $cTrace.IsEnabled = $states.cTrace.IsEnabled }
  if ($states.cGSA)      { $cGSA.IsChecked = $states.cGSA.IsChecked;        $cGSA.IsEnabled = $states.cGSA.IsEnabled }
  if ($states.cBPA)      { $cBPA.IsChecked = $states.cBPA.IsChecked;        $cBPA.IsEnabled = $states.cBPA.IsEnabled }
  if ($states.cSvcTrcOn) { $cSvcTrcOn.IsChecked = $states.cSvcTrcOn.IsChecked; $cSvcTrcOn.IsEnabled = $states.cSvcTrcOn.IsEnabled }
  if ($states.cFSL)      { $cFSL.IsChecked = $states.cFSL.IsChecked;        $cFSL.IsEnabled = $states.cFSL.IsEnabled }
  if ($states.cperf)     { $cperf.IsChecked = $states.cperf.IsChecked;      $cperf.IsEnabled = $states.cperf.IsEnabled }
  if ($states.TargetFolder) { $TargetFolder.IsEnabled = $states.TargetFolder.IsEnabled }
  if ($states.SelFolder) { $SelFolder.IsEnabled = $states.SelFolder.IsEnabled }
  if ($states.cJustOnOff) { $cJustOnOff.IsChecked = $states.cJustOnOff.IsChecked; $cJustOnOff.IsEnabled = $states.cJustOnOff.IsEnabled }
}

# ---- Browse button (WPF folder browser — works on Server Core) ----
$SelFolder.Add_Click({
    $selected = Show-FolderBrowserDialog -InitialPath $TargetFolder.Text
    if ($selected) {
        $TargetFolder.Text = $selected
    }
})

# Validate path on text change
$TargetFolder.Add_TextChanged({
    $Nextbtn.IsEnabled = filepathvalidformat $TargetFolder.Text
})

# ---- Next button ----
$Nextbtn.Add_Click({
    $Nextbtn.Visibility = [System.Windows.Visibility]::Collapsed
    $Okbtn.IsEnabled = $true
    $Okbtn.Visibility = [System.Windows.Visibility]::Visible
    $prevbtn.Visibility = [System.Windows.Visibility]::Visible
    GetUXStates
    $exit = @()
    if($cJustON.IsChecked){ $exit += $ExitTextOn }
    if($cJustOff.IsChecked){ $exit += $ExitTextOff }
    $exit += $ExitText
    Build-ExitPanel -Panel $DescriptionPanel -Parts $exit -ScriptSyntax (ScriptBuilder)
})

# ---- Back button ----
$prevbtn.Add_Click({
    $Nextbtn.Visibility = [System.Windows.Visibility]::Visible
    $Okbtn.IsEnabled = $false
    $Okbtn.Visibility = [System.Windows.Visibility]::Collapsed
    $prevbtn.Visibility = [System.Windows.Visibility]::Collapsed
    SetUXStates
    Build-TextBlockPanel -Panel $DescriptionPanel -Parts $ToolDescription
})

# ---- OK button ----
$Okbtn.Add_Click({
    $Window.Tag = "OK"
    $Window.Close()
})

# ---- Cancel button ----
$cnlbtn.Add_Click({
    $Window.Tag = "Cancel"
    $Window.Close()
})

# ---- Easter egg: click the version number a few times ----
$VersionRun = $Window.FindName("VersionRun")
$AccentBar  = $Window.FindName("AccentBar")
$EggText    = $Window.FindName("EggText")
$script:EggClicks   = 0
$script:EggLastTick = 0
if ($VersionRun) {
    $VersionRun.Add_MouseLeftButtonUp({
        $now = [Environment]::TickCount
        # reset the streak if more than 1.5s passed since the last click
        if (($now - $script:EggLastTick) -gt 1500) { $script:EggClicks = 0 }
        $script:EggLastTick = $now
        $script:EggClicks++
        if ($script:EggClicks -ge 5) {
            $script:EggClicks = 0
            if ($EggText.Visibility -eq [System.Windows.Visibility]::Visible) {
                $EggText.Visibility = [System.Windows.Visibility]::Collapsed
            }
            else {
                $EggText.Visibility = [System.Windows.Visibility]::Visible
                # playful grow animation on the accent underline
                if ($AccentBar) {
                    $anim = New-Object System.Windows.Media.Animation.DoubleAnimation
                    $anim.From = 50
                    $anim.To = 320
                    $anim.Duration = New-Object System.Windows.Duration ([TimeSpan]::FromMilliseconds(600))
                    $anim.AutoReverse = $true
                    $anim.EasingFunction = New-Object System.Windows.Media.Animation.CubicEase
                    $AccentBar.BeginAnimation([System.Windows.Shapes.Rectangle]::WidthProperty, $anim)
                }
                try { [System.Media.SystemSounds]::Asterisk.Play() } catch {}
            }
        }
    })
}

# Show the window
$null = $Window.ShowDialog()

if ($Window.Tag -eq "OK") {
    return New-Object psobject -Property @{
        Path = $TargetFolder.Text
        BPA = $cBPA.IsChecked
        GSA = $cGSA.IsChecked
        ServiceTraceOn = $cSvcTrcOn.IsChecked
        Perfmon = $cperf.IsChecked
        JustON = $cJustON.IsChecked
        JustOff = $cJustOff.IsChecked
        FullSecLog = $cFSL.IsChecked
    }
}
else {
    Write-Host "Script was canceled by User" -ForegroundColor Red
    exit
}
}
#endregion

#region EULA
$EULARegPath = "HKCU:\Software\Microsoft\CESDiagnosticTools"
$EULARegName = "MeapEULAAccept"

function Test-EULAAccepted {
    try {
        $val = Get-ItemPropertyValue -Path $EULARegPath -Name $EULARegName -ErrorAction Stop
        return [bool]$val
    } catch {
        return $false
    }
}

function Set-EULAAccepted {
    param([bool]$Accepted)
    if (!(Test-Path $EULARegPath)) {
        New-Item -Path $EULARegPath -Force | Out-Null
    }
    Set-ItemProperty -Path $EULARegPath -Name $EULARegName -Value ([int]$Accepted) -Type DWord
}

function Show-EULADialog {

$eulaParts = @(
    @{ Text = "MICROSOFT SOFTWARE LICENSE TERMS"; Bold = $true }
    @{ Text = "Microsoft Diagnostic Scripts and Utilities"; Bold = $true }
    @{ Text = "These license terms are an agreement between you and Microsoft Corporation (or one of its affiliates). IF YOU COMPLY WITH THESE LICENSE TERMS, YOU HAVE THE RIGHTS BELOW. BY USING THE SOFTWARE, YOU ACCEPT THESE TERMS."; Bold = $false }
    @{ Text = "1. INSTALLATION AND USE RIGHTS. Subject to the terms and restrictions set forth in this license, Microsoft Corporation (`"Microsoft`") grants you (`"Customer`" or `"you`") a non-exclusive, non-assignable, fully paid-up license to use and reproduce the script or utility provided under this license (the `"Software`"), solely for Customer's internal business purposes, to help Microsoft troubleshoot issues with one or more Microsoft products, provided that such license to the Software does not include any rights to other Microsoft technologies (such as products or services). `"Use`" means to copy, install, execute, access, display, run or otherwise interact with the Software."; Bold = $false; Indent = $true }
    @{ Text = "You may not sublicense the Software or any use of it through distribution, network access, or otherwise. Microsoft reserves all other rights not expressly granted herein, whether by implication, estoppel or otherwise. You may not reverse engineer, decompile or disassemble the Software, or otherwise attempt to derive the source code for the Software, except and to the extent required by third party licensing terms governing use of certain open source components that may be included in the Software, or remove, minimize, block, or modify any notices of Microsoft or its suppliers in the Software. Neither you nor your representatives may use the Software provided hereunder: (i) in a way prohibited by law, regulation, governmental order or decree; (ii) to violate the rights of others; (iii) to try to gain unauthorized access to or disrupt any service, device, data, account or network; (iv) to distribute spam or malware; (v) in a way that could harm Microsoft's IT systems or impair anyone else's use of them; (vi) in any application or situation where use of the Software could lead to the death or serious bodily injury of any person, or to physical or environmental damage; or (vii) to assist, encourage or enable anyone to do any of the above."; Bold = $false; Indent = $true }
    @{ Text = "2. DATA. Customer owns all rights to data that it may elect to share with Microsoft through using the Software. You can learn more about data collection and use in the help documentation and the privacy statement at https://aka.ms/privacy . Your use of the Software operates as your consent to these practices."; Bold = $false; Indent = $true }
    @{ Text = "3. FEEDBACK. If you give feedback about the Software to Microsoft, you grant to Microsoft, without charge, the right to use, share and commercialize your feedback in any way and for any purpose. You will not provide any feedback that is subject to a license that would require Microsoft to license its software or documentation to third parties due to Microsoft including your feedback in such software or documentation."; Bold = $false; Indent = $true }
    @{ Text = "4. EXPORT RESTRICTIONS. Customer must comply with all domestic and international export laws and regulations that apply to the Software, which include restrictions on destinations, end users, and end use. For further information on export restrictions, visit https://aka.ms/exporting ."; Bold = $false; Indent = $true }
    @{ Text = "5. REPRESENTATIONS AND WARRANTIES. Customer will comply with all applicable laws under this agreement, including in the delivery and use of all data. Customer or a designee agreeing to these terms on behalf of an entity represents and warrants that it (i) has the full power and authority to enter into and perform its obligations under this agreement, (ii) has full power and authority to bind its affiliates or organization to the terms of this agreement, and (iii) will secure the permission of the other party prior to providing any source code in a manner that would subject the other party's intellectual property to any other license terms or require the other party to distribute source code to any of its technologies."; Bold = $false; Indent = $true }
    @{ Text = "6. DISCLAIMER OF WARRANTY. THE SOFTWARE IS PROVIDED `"AS IS,`" WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL MICROSOFT OR ITS LICENSORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THE SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE."; Bold = $false; Indent = $true }
    @{ Text = "7. LIMITATION ON AND EXCLUSION OF DAMAGES. IF YOU HAVE ANY BASIS FOR RECOVERING DAMAGES DESPITE THE PRECEDING DISCLAIMER OF WARRANTY, YOU CAN RECOVER FROM MICROSOFT AND ITS SUPPLIERS ONLY DIRECT DAMAGES UP TO U.S. `$5.00. YOU CANNOT RECOVER ANY OTHER DAMAGES, INCLUDING CONSEQUENTIAL, LOST PROFITS, SPECIAL, INDIRECT, OR INCIDENTAL DAMAGES. This limitation applies to (i) anything related to the Software, services, content (including code) on third party Internet sites, or third party applications; and (ii) claims for breach of contract, warranty, guarantee, or condition; strict liability, negligence, or other tort; or any other claim; in each case to the extent permitted by applicable law. It also applies even if Microsoft knew or should have known about the possibility of the damages. The above limitation or exclusion may not apply to you because your state, province, or country may not allow the exclusion or limitation of incidental, consequential, or other damages."; Bold = $false; Indent = $true }
    @{ Text = "8. BINDING ARBITRATION AND CLASS ACTION WAIVER. This section applies if you live in (or, if a business, your principal place of business is in) the United States. If you and Microsoft have a dispute, you and Microsoft agree to try for 60 days to resolve it informally. If you and Microsoft can't, you and Microsoft agree to binding individual arbitration before the American Arbitration Association under the Federal Arbitration Act (`"FAA`"), and not to sue in court in front of a judge or jury. Instead, a neutral arbitrator will decide. Class action lawsuits, class-wide arbitrations, private attorney-general actions, and any other proceeding where someone acts in a representative capacity are not allowed; nor is combining individual proceedings without the consent of all parties. The complete Arbitration Agreement contains more terms and is at https://aka.ms/arb-agreement-4 . You and Microsoft agree to these terms."; Bold = $false; Indent = $true }
    @{ Text = "9. LAW AND VENUE. If U.S. federal jurisdiction exists, you and Microsoft consent to exclusive jurisdiction and venue in the federal court in King County, Washington for all disputes heard in court (excluding arbitration). If not, you and Microsoft consent to exclusive jurisdiction and venue in the Superior Court of King County, Washington for all disputes heard in court (excluding arbitration)."; Bold = $false; Indent = $true }
    @{ Text = "10. ENTIRE AGREEMENT. This agreement, and any other terms Microsoft may provide for supplements, updates, or third-party applications, is the entire agreement for the software."; Bold = $false; Indent = $true }
)

[xml]$eulaXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="ADFS Diagnostic Tools - License Agreement"
        Height="800" Width="860" 
        WindowStartupLocation="CenterScreen"
        ResizeMode="NoResize"
        Background="#F3F3F3">
    <Window.Resources>
        <SolidColorBrush x:Key="AccentBrush" Color="#0078D4"/>
        <SolidColorBrush x:Key="AccentHoverBrush" Color="#106EBE"/>
        <SolidColorBrush x:Key="AccentPressedBrush" Color="#005A9E"/>
        <SolidColorBrush x:Key="CardBrush" Color="#FFFFFF"/>
        <SolidColorBrush x:Key="BorderBrush" Color="#E1E1E1"/>
        <SolidColorBrush x:Key="TextPrimary" Color="#1A1A1A"/>
        <FontFamily x:Key="AppFont">Segoe UI</FontFamily>

        <Style x:Key="PrimaryButton" TargetType="Button">
            <Setter Property="Background" Value="{StaticResource AccentBrush}"/>
            <Setter Property="Foreground" Value="White"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{StaticResource AppFont}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="MinWidth" Value="100"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}" BorderThickness="0">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="{StaticResource AccentHoverBrush}"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="{StaticResource AccentPressedBrush}"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="SecondaryButton" TargetType="Button">
            <Setter Property="Background" Value="{StaticResource CardBrush}"/>
            <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{StaticResource AppFont}"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="MinWidth" Value="100"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="BorderBrush" Value="{StaticResource BorderBrush}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                BorderBrush="{TemplateBinding BorderBrush}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#E8E8E8"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#D0D0D0"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>

    <Grid Margin="16">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <StackPanel Grid.Row="0" Margin="0,0,0,8">
            <TextBlock Text="License Agreement" FontSize="20" FontWeight="Bold"
                       FontFamily="{StaticResource AppFont}" Foreground="{StaticResource AccentBrush}"/>
            <Rectangle Height="2" Fill="{StaticResource AccentBrush}" Margin="0,6,0,0"
                       HorizontalAlignment="Left" Width="50" RadiusX="1" RadiusY="1"/>
            <TextBlock Text="Please read the following license agreement carefully before continuing."
                       FontSize="13" FontFamily="{StaticResource AppFont}" Foreground="{StaticResource TextPrimary}"
                       Margin="0,8,0,0"/>
        </StackPanel>

        <Border Grid.Row="1" Background="White" CornerRadius="6"
                BorderBrush="{StaticResource BorderBrush}" BorderThickness="1" Margin="0,4,0,0">
            <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="12,8">
                <StackPanel x:Name="EulaPanel" Grid.IsSharedSizeScope="True"
                            TextBlock.FontSize="13" TextBlock.FontFamily="{StaticResource AppFont}"
                            TextBlock.Foreground="{StaticResource TextPrimary}" TextBlock.LineHeight="20"/>
            </ScrollViewer>
        </Border>

        <StackPanel Grid.Row="2" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0">
            <Button x:Name="AcceptBtn" Content="Accept" Style="{StaticResource PrimaryButton}" Margin="0,0,10,0"/>
            <Button x:Name="DeclineBtn" Content="Decline" Style="{StaticResource SecondaryButton}"/>
        </StackPanel>
    </Grid>
</Window>
"@

    $reader = New-Object System.Xml.XmlNodeReader $eulaXaml
    $eulaWindow = [Windows.Markup.XamlReader]::Load($reader)

    $eulaPanel  = $eulaWindow.FindName("EulaPanel")
    $acceptBtn  = $eulaWindow.FindName("AcceptBtn")
    $declineBtn = $eulaWindow.FindName("DeclineBtn")

    Build-TextBlockPanel -Panel $eulaPanel -Parts $eulaParts

    $acceptBtn.Add_Click({
        $eulaWindow.Tag = "Accept"
        $eulaWindow.Close()
    })

    $declineBtn.Add_Click({
        $eulaWindow.Tag = "Decline"
        $eulaWindow.Close()
    })

    $null = $eulaWindow.ShowDialog()
    return $eulaWindow.Tag
}
#endregion EULA
##########################################################################
#region Execution
#enumerate how many switches had been provided (excluding AcceptEula which is not an operational switch)
$switchCount = ($PSBoundParameters.Keys | Where-Object { $_ -ne 'AcceptEula' -and $PSBoundParameters[$_] -is [switch] }).Count
# EULA check - verify acceptance before proceeding
if ($AcceptEula) {
    Set-EULAAccepted -Accepted $true
    Write-Host "EULA accepted via -AcceptEula parameter" -ForegroundColor Green
}
elseif (!(Test-EULAAccepted)) {
    $eulaResult = Show-EULADialog
    if ($eulaResult -eq "Accept") {
        Set-EULAAccepted -Accepted $true
        Write-Host "EULA accepted" -ForegroundColor Green
    } else {
        Write-Host "EULA declined. Exiting." -ForegroundColor Red
        exit
    }
}
#Prereq checks if we should run the script. Block IS, must be 64bit must be admin and service must be installed
if(!$testpilot) {
  $cancelexec=@()
  if ($null -ne $psISE) {
     $cancelexec+= "Error: You cannot run this script in Powershell ISE. Run it again in a 64-bit Powershell."
   }

  if (![System.Environment]::Is64BitProcess) {
     $cancelexec+= "Error: You cannot run the script in Windows Powershell (x86). Run it again in a 64-bit Powershell."
   }

  if (-NOT ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
     $cancelexec+= "Error: You are not running this as local administrator. Run it again in an elevated prompt."
   }

  if (!$IsServiceInstalled)   {
    #Comment: If the service is not installed we assume that we may only want to run the BPA /Connectivity Analyzer prior to installation
    #we will skip UI and instead continue with BPA 
    #Admin will be prompted if he wants to run BPA or exit
    $BPA = $True
    $switchCount=1
  }
  
  if ($cancelexec.count -gt 0) {
  $cancelexec.foreach({Write-Host $_ -ForegroundColor Red}) 
  Read-Host "Press Enter to exit..."
  Exit
  }
}
#if no switches are provided and no path is declared we will call UX 
if ([string]::IsNullOrEmpty($Path) -AND ($null -eq $switchCount -or $switchCount -eq 0)) {
$RunProp = RunDialog
$Path = $RunProp.Path.ToString()
$GSA = $RunProp.GSA
$BPA = $RunProp.BPA
$ServiceTraceOn = $RunProp.ServiceTraceOn
$JustOn = $RunProp.JustOn
$JustOff = $RunProp.JustOff
$FullSecLog = $RunProp.FullSecLog
}

if ($Privacy -eq $True) {
    ConsoleEula
     Break
   }

while ($BPA -eq $true) {
  if (!($skipcheck) -AND $IsServiceInstalled -eq $false) {
    Write-Host "Warning: The Microsoft Entra Private Connector service is not installed on this computer.`r`nYou can run the Best Practice Analyzer to check prerequisites or exit the script." -ForegroundColor Yellow
    #$cancelexec+= "Error: It seems the installed connector service is not supported by the script. Please follow the article and upgrade the connector.`r`nRef.: https://learn.microsoft.com/en-us/entra/identity/app-proxy/application-proxy-release-version-history"
      do {
        $(Write-Host "`r`nPress 'E' to Exit or 'C' to run the Best Practice Analyzer:" -ForegroundColor Yellow -NoNewLine ; $userInput = Read-Host)
      } while ($userInput -ne 'E' -and $userInput -ne 'C')

      if ($userInput -eq 'E') {
        Exit
      }
    #in case we re-run BPA we dont want to prompt this again  
    $skipcheck = $true
    }
  #we got here so user wants to run BPA. Create Tempfile for storing the test results
  if (!($tmpFile)) {
    $tmpFile = [System.IO.Path]::GetTempFileName()
  }
  #run the BPA itself
  Invoke-BPA      
  # When done prompt the user if he wants to re-run or end the script
  $(Write-Host "`r`nPress 'E' to Exit or 'R' to re-run the Best Practice Analyzer:" -ForegroundColor Yellow -NoNewLine ; $userInput = Read-Host)

  if ($userInput -eq 'E') {
    #on exit retain the BPA result in a temp file so it can be shared with support
    $bparesult = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($tmpFile), "bpa_results$((Get-Date).ToString("_yyyy_MM_dd_HH_mm_ss")).log")
    [System.IO.File]::Move($tmpFile, $bparesult)
      Write-Host "`nResults have been additionally saved to: $bparesult" -ForegroundColor Yellow
      $ppid = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId
      if ((Get-Process -Id $ppid -ErrorAction SilentlyContinue).ProcessName -eq 'explorer') { Read-Host "`nPress Enter to exit..." }
      Exit
  } elseif ($userInput -eq 'R') {
      continue
  }

  # Break the loop if BPA is false or no valid input is received
  Write-Host "`nUnexpected key has been pressed. Exiting BPA" -ForegroundColor Red;
  $bparesult = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($tmpFile), "bpa_results$((Get-Date).ToString("_yyyy_MM_dd_HH_mm_ss")).log")
  [System.IO.File]::Move($tmpFile, $bparesult);
  Write-Host "`nResults have been additionally saved to: $bparesult" -ForegroundColor Yellow
  #check if invoked from explorer, if true autoclose may terminate te window before user can see the file location
  $ppid = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId
  if ((Get-Process -Id $ppid -ErrorAction SilentlyContinue).ProcessName -eq 'explorer') { Read-Host "`nPress Enter to exit..."}
  Exit
}

      
if ($GSA -eq $True -and ($JustOn -eq $True -or $JustOff -eq $True)) {
    Write-Warning "You cannot use the GSA parameter with parameters like -JustOn, -JustOff, -FullSecLog."
    Break
   }
if ($GSA -eq $True) {$ServiceTraceOn = $True} 
if ($ServiceTraceOn -eq $True -or $JustOn -eq $True -or $JustOff -eq $True) {
        if ($IsServiceInstalled -eq $False) {
           Write-Host "Warning: The script has been started with the switch ServiceTraceOn or JustOn or JustOff or GSA.`nThe script terminates, because the Microsoft Entra application proxy service is not installed on this computer..." -ForegroundColor Yellow
           Break;
        }             
        else {
          Write-Host "Warning: The script has been started with the switch ServiceTraceOn or JustOn or JustOff or GSA.`nThis will restart the Microsoft Entra application proxy service.`n Please press the y key, in case we can continue... Pressing any other key stops the data collector script." -ForegroundColor Yellow
          $silencer = $host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")

          If ($silencer.Character -ne "y" -and $silencer.Character -ne "Y") {
          Write-Host "Service restart won't be executed. The script is terminated." -ForegroundColor Red
          Break;
          }
  
          $fileToCheck = "$env:ProgramData\Microsoft\" + $C_PD + "\" + $AgentLogFileName

          if (Test-Path $fileToCheck -PathType leaf) {
            $extendedFileName = $AgentLogFileName + (Get-Date).Year + (Get-Date).Month + (Get-Date).Day + (Get-Date).Hour + (Get-Date).Minute
            Rename-Item -Path $fileToCheck -NewName $extendedFileName -ErrorAction SilentlyContinue
          }
        }
}

if ($JustOn -eq $True) {         
       Write-Host "Starting the Service Trace" -ForegroundColor Cyan
       ServiceTraceStart

       Write-Host "Starting the Service Trace. Finished." -ForegroundColor Cyan
       Break;
  }

if ($JustOff -eq $True) {      
       Write-Host "Stopping the Service Trace" -ForegroundColor Cyan
       ServiceTraceStop

       Write-Host "Stopping the Service Trace. Finished." -ForegroundColor Cyan
       Break;
  }

#if we run the script with params from terminalconsole we need to check the location
if(![string]::IsNullOrEmpty($Path) ) {
       if (-not (filepathvalidformat $Path)) {
          Write-Host "`r`nERROR: The $Path seems to be incorrect. Please use an absolute path like C:\TempData. Ensure the volume has at least 10gb of free space" -ForegroundColor Red
          Break;
       }
  }

if(Test-Path -Path $Path) {  
  Write-Host "Your folder: $Path already exists. Starting Data Collection..." -ForegroundColor Cyan
  }
else {
 Write-Host "Your Logfolder: $Path does not exist. Creating Folder" -ForegroundColor Cyan
 
  Try { 
      New-Item -ItemType directory -Path $Path -Force -ErrorAction Stop | Out-Null 
  }
  Catch {
      Write-Warning "The directory could not be created. The script must be terminated." -ForegroundColor Red
      Break;
  }
}

$TraceDir = $Path +"\temporary"
# Save execution output to file
Start-Transcript -Path "$TraceDir\$env:ComputerName-output.txt" -Append -IncludeInvocationHeader 

Write-Host "Script version: $ScriptVersion" -ForegroundColor Cyan

Write-Host "Timezone: $([System.TimeZoneInfo]::Local.StandardName)" -ForegroundColor Cyan
Write-Host "Execution date and time (UTC): $([DateTime]::UtcNow )" -ForegroundColor Cyan

Write-Host "The computer is domain joined: $($isdomainjoined)" -ForegroundColor Cyan
Write-Host "The Microsoft Entra Private Connector service is installed on the computer: $($IsServiceInstalled)" -ForegroundColor Cyan

if ($ServiceTraceOn -eq $True) {  
  Write-Host "Switch -ServiceTraceOn was set." -ForegroundColor Cyan }
else { 
  Write-Host "Switch -ServiceTraceOn was not set." -ForegroundColor Cyan }

if ($Perfmon -eq $True) {  
  Write-Host "Switch -Perfmon was set." -ForegroundColor Cyan }
else { 
  Write-Host "Switch -Perfmon was not set." -ForegroundColor Cyan }

if ($GSA -eq $True) {  
  Write-Host "Switch -GSA was set." -ForegroundColor Cyan }
else {  
  Write-Host "Switch -GSA was not set." -ForegroundColor Cyan }

Write-Host "Creating Temporary Folder in $path" -ForegroundColor Cyan

New-Item -ItemType directory -Path $TraceDir -Force | Out-Null

# start&stop a dummy NETSH trace first time to make sure network sniff works correct
NetshTraceFix
# 

Write-Host " Data Collection is ready to start`n Prepare other computers to start collecting data.`n When ready, press any key to start the collection..." -ForegroundColor Green
$silencer = $host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")

Write-Host "Repro start date and time (UTC): $([DateTime]::UtcNow )" -ForegroundColor Cyan

$starttime = [Datetime]::Now

Write-Host "Configuring Event Logging" -ForegroundColor Cyan

If ($IsServiceInstalled -eq $True) { 
  $ServicesDebugEvents += $AADAPDebugEvents
  }
EnableDebugEvents $ServicesDebugEvents


Write-Host "Configuring Additional Debug Logging" -ForegroundColor Cyan
LogManStart

Write-Host "Starting AppProxyTrace" -ForegroundColor Cyan

If ($IsServiceInstalled-eq $True -and $GSA -eq $False) {
     AppProxyTraceStart
  }

if ($ServiceTraceOn -eq $True) {
        Write-Host "Starting Service Trace" -ForegroundColor Cyan
        ServiceTraceStart

       Write-Host "Allowing the service time to be able to establish the connections to the Azure endpoints." -ForegroundColor Yellow
       Start-Sleep -Seconds 15
  }

if ($isdomainjoined -eq $True) {    
   Write-Host "Flushing Kerberos cache" -ForegroundColor Cyan
   FlushKerberosCache

   Write-Host "Configuring Netlogon Debug Logging" -ForegroundColor Cyan
   EnableNetlogonDebug
  }

Write-Host "Collecting Early Data..." -ForegroundColor Cyan
AllOtherLogs

If ($IsServiceInstalled-eq $False) {
     Write-Host "Starting Windows Installer Logging" -ForegroundColor Cyan
     StartWindowsInstallerLogging
  }

if ($Perfmon -eq $True) {
      if ($IsServiceInstalled -eq $True)
       {
         Write-Host "Starting Performance data collection." -ForegroundColor Cyan
         PerfmonStart
       }
       else
       {
         Write-Host "Service is not installed. Perfmon won't be started." -ForegroundColor Yellow
         $Perfmon = $False     
       }
  }  

Write-Host " Data Collection started`n Proceed reproducing the problem.`n Press any key to stop the collection..." -ForegroundColor Green
Write-Host " Furthermore the data collection will be stopped, when the script detects the file stop.txt in the directory $Path"  -ForegroundColor Green

$notpressed = $true
$startDateTime = [Datetime]::Now
$checkInterval = 20
$checkPath = $Path + "\stop.txt" 

While( $notpressed ) {

     if([console]::KeyAvailable) {
         Write-Host "Keypress detected, stopping the trace" -ForegroundColor Yellow
         $notpressed = $false    
       }    
      else {
         $CurrentDateTime = [Datetime]::Now

         if ($CurrentDateTime -gt $startDateTime.AddSeconds($checkInterval))
          {
            $startDateTime = $CurrentDateTime

            if (Test-Path -Path $checkPath)
             {
               Write-Host "stop.txt detected, stopping the trace" -ForegroundColor Yellow
               $notpressed = $false
             }
          }
        }
 }

Write-Host "Repro stop date and time (UTC): $([DateTime]::UtcNow )" -ForegroundColor Cyan
Write-Host "Stopping Event Debug Logging" -ForegroundColor Cyan

if ($Perfmon -eq $True) {
       Write-Host "Stopping Performance data collection." -ForegroundColor Cyan
       PerfmonStop
      }  

DisableDebugEvents $ServicesDebugEvents

if ($isdomainjoined -eq $True) {    
   Write-Host "Disabling Netlogon Debug Logging" -ForegroundColor Cyan
   DisableNetlogonDebug
  }

If ($IsServiceInstalled-eq $False) {
     Write-Host "Stopping Windows Installer Logging" -ForegroundColor Cyan
     StopWindowsInstallerLogging
   }

If ($IsServiceInstalled-eq $True -and $GSA -eq $False) {
     Write-Host "Stopping AppProxyTrace" -ForegroundColor Cyan
     AppProxyTraceStop
   }

Write-Host "Stopping Additional Debug Logging" -ForegroundColor Cyan
LogManStop

if ($ServiceTraceOn -eq $True) {
       Write-Host "Stopping Service Trace" -ForegroundColor Cyan
       ServiceTraceStop
      }  

Write-Host "Exporting Event Logs" -ForegroundColor Cyan

[int]$endtimeinmsec = (New-TimeSpan -start $starttime -end (get-date).AddMinutes(5)).TotalMilliseconds

ExportEventLogs $ServicesExportEvents $endtimeinmsec

If ($IsServiceInstalled-eq $True) {
     ExportEventLogs $AADAPExportEvents $endtimeinmsec
   }

Write-Host "Consolidating Logfiles" -ForegroundColor Cyan

Write-Host "Collecting operating system logs" -ForegroundColor Cyan

GatherTheRest

Write-Host "Collecting Microsoft Entra application proxy related logs" -ForegroundColor Cyan

GetAADAPConfig

If ($IsServiceInstalled-eq $True) {
     Write-Host "Collecting debug logs, traces" -ForegroundColor Cyan
     GetAADAPConfig2
   }

Write-Host "Execution stop date and time (Local): $([DateTime]::Now)" -ForegroundColor Cyan
Write-Host "Repro stop date and time (UTC): $([DateTime]::UtcNow )" -ForegroundColor Cyan

Stop-Transcript

Write-Host "Almost done. We are compressing all Files. This may take some minutes" -ForegroundColor Cyan
EndOfCollection

# Flush any buffered keystrokes so the prompt actually waits for the user
try { $Host.UI.RawUI.FlushInputBuffer() } catch { }
while ([console]::KeyAvailable) { [void][console]::ReadKey($true) }
Read-Host "`nPress Enter to exit..."
Start-Process $Path  #open the file location
#endregion
