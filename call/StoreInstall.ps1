# Installe ou met à jour des applications du Microsoft Store sans le Store ni winget,
# uniquement depuis les serveurs de Microsoft : le catalogue (displaycatalog) donne la
# catégorie Windows Update de l'application, puis FE3, le service de livraison du Store,
# donne ses paquets et leurs liens sur le CDN de Microsoft.
# Une version déjà installée, égale ou plus récente, est laissée telle quelle.
# Usage : powershell -ExecutionPolicy Bypass -File StoreInstall.ps1 <ProductId> [<ProductId>...]
param([Parameter(Mandatory, ValueFromRemainingArguments)][string[]]$ProductIds)

$ErrorActionPreference = 'Stop'
# La barre de progression d'Invoke-WebRequest ralentit fortement les téléchargements.
$ProgressPreference = 'SilentlyContinue'

$Fe3Url = 'https://fe3.delivery.mp.microsoft.com/ClientWebService/client.asmx'
$Fe3Ns = 'http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService'
$Arch = @{ AMD64 = 'x64'; ARM64 = 'arm64'; x86 = 'x86' }[$env:PROCESSOR_ARCHITECTURE]
$OsVersion = [Environment]::OSVersion.Version.ToString()
$DeviceAttributes = "FlightRing=Retail;App=WU;AppVer=$OsVersion;OSVersion=$OsVersion;" +
    "OSArchitecture=$env:PROCESSOR_ARCHITECTURE;DeviceFamily=Windows.Desktop;"

# Mises à jour de base que FE3 attend comme déjà installées : sans elles, il ne
# renvoie aucun paquet.
$InstalledNonLeafUpdateIds = @(
    1, 2, 3, 11, 19, 544, 549, 2359974, 2359977, 5169044, 8788830, 23110993, 23110994,
    54341900, 54343656, 59830006, 59830007, 59830008, 60484010, 62450018, 62450019,
    62450020, 66027979, 66053150, 97657898, 98822896, 98959022, 98959023, 98959024,
    98959025, 98959026, 104433538, 104900364, 105489019, 117765322, 129905029, 130040031,
    132387090, 132393049, 133399034, 138537048, 140377312, 143747671, 158941041, 158941042,
    158941043, 158941044, 159123858, 159130928, 164836897, 164847386, 164848327, 164852241,
    164852246, 164852252, 164852253
)

# Envoie une requête SOAP à FE3. L'en-tête de sécurité est exigé, même vide : une
# application gratuite ne demande pas de compte Microsoft.
function Invoke-Fe3([string]$Url, [string]$Action, [string]$Body) {
    $envelope = @"
<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope">
<s:Header>
<a:Action s:mustUnderstand="1">$Fe3Ns/$Action</a:Action>
<a:MessageID>urn:uuid:$([guid]::NewGuid())</a:MessageID>
<a:To s:mustUnderstand="1">$Url</a:To>
<o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
<wuws:WindowsUpdateTicketsToken wsu:id="ClientMSA" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wuws="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization">
<TicketType Name="MSA" Version="1.0" Policy="MBI_SSL"/>
</wuws:WindowsUpdateTicketsToken>
</o:Security>
</s:Header>
<s:Body>$Body</s:Body>
</s:Envelope>
"@
    $response = Invoke-WebRequest -UseBasicParsing -Uri $Url -Method Post `
        -ContentType 'application/soap+xml; charset=utf-8' -Body $envelope
    [xml]$response.Content
}

# Les fragments Xml de FE3 sont des suites d'éléments sans racine.
function ConvertFrom-Fragment([string]$Fragment) {
    [xml]"<root>$Fragment</root>"
}

# Paquets proposés par FE3 pour une catégorie : nom, version et architecture tirés du
# nom complet du paquet (Nom_Version_Architecture_Ressource_Éditeur), avec l'identité
# de mise à jour qui sert à demander son lien.
function Get-Fe3Packages([string]$CategoryId) {
    $cookie = (Invoke-Fe3 $Fe3Url 'GetCookie' "<GetCookie xmlns=`"$Fe3Ns`"/>").
        GetElementsByTagName('EncryptedData')[0].InnerText
    $installedIds = ($InstalledNonLeafUpdateIds | ForEach-Object { "<int>$_</int>" }) -join ''
    $sync = Invoke-Fe3 $Fe3Url 'SyncUpdates' @"
<SyncUpdates xmlns="$Fe3Ns">
<cookie><Expiration>2045-03-11T02:02:48Z</Expiration><EncryptedData>$cookie</EncryptedData></cookie>
<parameters>
<ExpressQuery>false</ExpressQuery>
<InstalledNonLeafUpdateIDs>$installedIds</InstalledNonLeafUpdateIDs>
<OtherCachedUpdateIDs/>
<SkipSoftwareSync>false</SkipSoftwareSync>
<NeedTwoGroupOutOfScopeUpdates>true</NeedTwoGroupOutOfScopeUpdates>
<FilterAppCategoryIds><CategoryIdentifier><Id>$CategoryId</Id></CategoryIdentifier></FilterAppCategoryIds>
<TreatAppCategoryIdsAsInstalled>true</TreatAppCategoryIdsAsInstalled>
<AlsoPerformRegularSync>false</AlsoPerformRegularSync>
<ComputerSpec/>
<ExtendedUpdateInfoParameters>
<XmlUpdateFragmentTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType></XmlUpdateFragmentTypes>
<Locales><string>en-US</string></Locales>
</ExtendedUpdateInfoParameters>
<ClientPreferredLanguages><string>en-US</string></ClientPreferredLanguages>
<ProductsParameters>
<SyncCurrentVersionOnly>false</SyncCurrentVersionOnly>
<DeviceAttributes>$DeviceAttributes</DeviceAttributes>
<CallerAttributes>Interactive=1;IsSeeker=0;</CallerAttributes>
<Products/>
</ProductsParameters>
</parameters>
</SyncUpdates>
"@

    $identities = @{}
    foreach ($info in $sync.GetElementsByTagName('UpdateInfo')) {
        $identity = (ConvertFrom-Fragment $info.Xml).SelectSingleNode('//UpdateIdentity')
        if ($identity) { $identities[$info.ID] = $identity }
    }

    foreach ($update in $sync.GetElementsByTagName('Update')) {
        foreach ($file in (ConvertFrom-Fragment $update.Xml).SelectNodes('//File')) {
            $moniker = $file.InstallerSpecificIdentifier
            if (-not $moniker -or -not $identities.ContainsKey($update.ID)) { continue }
            $parts = $moniker.Split('_')
            [pscustomobject]@{
                Name     = $parts[0]
                Version  = [version]$parts[1]
                Arch     = $parts[2]
                FileName = $file.FileName
                UpdateId = $identities[$update.ID].UpdateID
                Revision = $identities[$update.ID].RevisionNumber
            }
        }
    }
}

# Lien de téléchargement d'un paquet : celui dont l'adresse porte le nom du fichier
# (les autres liens de la même mise à jour sont ses métadonnées).
function Get-Fe3FileUrl($Package) {
    $response = Invoke-Fe3 "$Fe3Url/secured" 'GetExtendedUpdateInfo2' @"
<GetExtendedUpdateInfo2 xmlns="$Fe3Ns">
<updateIDs><UpdateIdentity><UpdateID>$($Package.UpdateId)</UpdateID><RevisionNumber>$($Package.Revision)</RevisionNumber></UpdateIdentity></updateIDs>
<infoTypes><XmlUpdateFragmentType>FileUrl</XmlUpdateFragmentType></infoTypes>
<deviceAttributes>$DeviceAttributes</deviceAttributes>
</GetExtendedUpdateInfo2>
"@
    $fileId = [IO.Path]::GetFileNameWithoutExtension($Package.FileName)
    $response.GetElementsByTagName('Url') | ForEach-Object { $_.InnerText } |
        Where-Object { $_ -like "*$fileId*" } | Select-Object -First 1
}

# Installe un paquet, sauf si une version égale ou plus récente est déjà là. Un bundle
# s'installe sous l'architecture de la machine : sa version se compare sans elle.
function Install-Fe3Package($Package) {
    $isBundle = $Package.FileName -like '*bundle'
    $installed = Get-AppxPackage -Name $Package.Name |
        Where-Object { $isBundle -or "$($_.Architecture)" -eq $Package.Arch } |
        Sort-Object { [version]$_.Version } -Descending | Select-Object -First 1
    if ($installed -and [version]$installed.Version -ge $Package.Version) {
        Write-Host "[OK] $($Package.Name) $($installed.Version) : up to date / à jour"
        return $true
    }

    $path = Join-Path $env:TEMP "$($Package.Name)_$($Package.Version)$([IO.Path]::GetExtension($Package.FileName))"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri (Get-Fe3FileUrl $Package) -OutFile $path
        Add-AppxPackage -Path $path
        Write-Host "[OK] $($Package.Name) $($Package.Version)"
        return $true
    } catch {
        Write-Host "[!] $($Package.Name) $($Package.Version) : $($_.Exception.Message.Split("`n")[0])"
        return $false
    } finally {
        Remove-Item $path -Force -ErrorAction SilentlyContinue
    }
}

$failed = $false
foreach ($productId in $ProductIds) {
    try {
        $product = Invoke-RestMethod "https://displaycatalog.mp.microsoft.com/v7.0/products/$productId`?market=US&languages=en-US,neutral"
        $fulfillment = $product.Product.DisplaySkuAvailabilities[0].Sku.Properties.FulfillmentData
        $mainName = $fulfillment.PackageFamilyName.Split('_')[0]
        # Les paquets chiffrés (.eappx, .emsixbundle...) ne s'installent que par le Store.
        $packages = Get-Fe3Packages $fulfillment.WuCategoryId |
            Where-Object { $_.FileName -notmatch '\.e(appx|msix)' -and $_.Arch -in 'neutral', $Arch } |
            Group-Object Name |
            ForEach-Object { $_.Group | Sort-Object Version -Descending | Select-Object -First 1 }
    } catch {
        Write-Host "[!] $productId : $($_.Exception.Message.Split("`n")[0])"
        $failed = $true
        continue
    }
    if (-not $packages) {
        Write-Host "[!] $productId : no package found / aucun paquet trouvé"
        $failed = $true
        continue
    }
    # Dépendances (frameworks) d'abord, l'application ensuite.
    foreach ($package in ($packages | Sort-Object { $_.Name -eq $mainName })) {
        if (-not (Install-Fe3Package $package)) { $failed = $true }
    }
}
if ($failed) { exit 1 }
