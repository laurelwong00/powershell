<# 
    ITP4406 Assignment Admin Panel
    NOTE: Run on Domain Controller with ActiveDirectory module available.
#>

Import-Module ActiveDirectory

#---------------------------
# Helper: Strict Y/N reader
#---------------------------
function Read-YN {
    param(
        [string]$Prompt
    )
    while ($true) {
        $ans = Read-Host $Prompt
        if ($null -eq $ans) {
            Write-Host "Please enter Y or N." -ForegroundColor Yellow
            continue
        }
        $ans = $ans.Trim()
        if ($ans -eq "") {
            Write-Host "Please enter Y or N." -ForegroundColor Yellow
            continue
        }
        $upper = $ans.ToUpper()
        if ($upper -eq "Y" -or $upper -eq "N") {
            return $upper
        }
        Write-Host "Invalid input. Please enter Y or N." -ForegroundColor Yellow
    }
}

#------------------------------------
# 0.1 Print the admin panel banner
#------------------------------------
function print_title {
    Write-Host ""
    Write-Host "IT114122 HD in Cybersecurity - ITP4406 Assignment" -ForegroundColor Red
    Write-Host ""
    Write-Host " Author:Laurel Wong" -ForegroundColor Blue
    Write-Host " Admin Panel" -ForegroundColor Yellow
    Write-Host "--------------------------------------------------------------"
    Write-Host ""
    Write-Host "Current information:"
}

#------------------------------------------------
# 0.2 Print basic information of current machine
#------------------------------------------------
function print_basic_information {

    $date = Get-Date -Format "M/d/yyyy"
    $time = Get-Date -Format "h:mm tt"
    $user = "$env:USERDOMAIN\$env:USERNAME"
    $comp = $env:COMPUTERNAME

    Write-Host ""
    Write-Host ("{0,-10}{1,-10}{2,-20}{3,-15}" -f "Date","Time","Username","Computer")
    Write-Host ("{0,-10}{1,-10}{2,-20}{3,-15}" -f "----","----","--------","--------")
    Write-Host ("{0,-10}{1,-10}{2,-20}{3,-15}" -f $date,$time,$user,$comp)
    Write-Host ""
}

#------------------------------
# 0.3 Print main menu
#------------------------------
function print_menu {

    Write-Host ""
    Write-Host "[1] Domain User Report" -ForegroundColor Green
    Write-Host ""
    Write-Host "[2] User Management" -ForegroundColor Green
    Write-Host ""
    Write-Host "[3] Check Stored Report" -ForegroundColor Green
    Write-Host ""
    Write-Host "(Press 'Q' to Exit)"
    Write-Host "(Press 'C' to Clear Log)"
    Write-Host ""
}

#----------------------------------------
# 0.4 Clear security log from all hosts
#----------------------------------------
function clear_sec_log {
    Write-Host "Clearing Security logs on all domain computers..." -ForegroundColor Yellow
    $global:computersname | ForEach-Object {
        $currentcomp = [System.Environment]::MachineName + "." + $global:dnsroot
        try {
            if ($currentcomp -ne $_) {
                Invoke-Command -ComputerName $_ -ScriptBlock { Clear-EventLog -LogName Security }
            } else {
                Clear-EventLog -LogName Security
            }
            Write-Host " Cleared Security log on $_"
        }
        catch {
            Write-Host " Failed to clear Security log on $_ : $_" -ForegroundColor Yellow
        }
    }
    Write-Host "Done.`n"
}

<# ------------------ PART 1 : DOMAIN USER REPORT ------------------ #>

#------------------------------------------------
# 1.1 Get 4624 login logs for a user
#------------------------------------------------
function logon_log {
    Param(
        [string]$username
    )

    Write-Host ""
    Write-Host "Account Logon Event (4624)" -ForegroundColor Yellow
    Write-Host "--------------------------`n"

    $allLogs = @()

    # Remote computers
    foreach ($comp in $global:computersname) {
        try {
            $tmp = Invoke-Command -ComputerName $comp -ScriptBlock {
                Get-WinEvent -FilterHashtable @{LogName="Security";Id=4624}
            } -ErrorAction Stop
            foreach ($e in $tmp) {
                # Attach machine name explicitly
                $e | Add-Member -NotePropertyName FromHost -NotePropertyValue $comp -Force
                $allLogs += $e
            }
        }
        catch {
            Write-Host "   Cannot read Security log from $comp" -ForegroundColor Yellow
        }
    }

    # Also DC local
    try {
        $local = Get-WinEvent -FilterHashtable @{LogName="Security";Id=4624}
        foreach ($e in $local) {
            $e | Add-Member -NotePropertyName FromHost -NotePropertyValue $env:COMPUTERNAME -Force
            $allLogs += $e
        }
    }
    catch {}

    if ($allLogs.Count -eq 0) {
        throw "No Security event logs available."
    }

    # Filter by username inside message
    $filtered = $allLogs | Where-Object { $_.Message -match "(?im)Account Name:\s*$username`b" }

    if ($filtered.Count -eq 0) {
        throw "No login events (4624) found for $username."
    }

    $report = foreach ($evt in $filtered) {
        $msg = $evt.Message

        $null = $msg -match "Logon Type:\s+(\d+)"
        $logonType = $Matches[1]

        $null = $msg -match "Source Network Address:\s+(.+)"
        $ip = $Matches[1].Trim()

        $null = $msg -match "Logon ID:\s+([^\r\n]+)"
        $logonId = $Matches[1].Trim()

        [PSCustomObject]@{
            Source       = $evt.FromHost
            DateTime     = $evt.TimeCreated
            User         = $username
            IpAddress    = $ip
            LogonType    = $logonType
            LogonId      = $logonId
            EventRecordID= $evt.RecordId
            SID          = $evt.UserId.Value
        }
    }

    $report | Sort-Object DateTime | Format-Table -AutoSize

    # Ask to store report
    $ans = Read-YN "To store the above login report for $username ?[Y/N] : "
    if ($ans -eq "Y") {
        $defaultPath = "C:\Users\Administrator\Downloads\sssm-report"
        if (!(Test-Path $defaultPath)) {
            New-Item -Path $defaultPath -ItemType Directory | Out-Null
            Write-Host "Folder created: $defaultPath"
        }

        $fname = Read-Host "Text Filename :"
        if (-not $fname.EndsWith(".txt")) { $fname = "$fname.txt" }

        $full = Join-Path $defaultPath $fname
        $report | Sort-Object DateTime | Format-Table -AutoSize | Out-String | Out-File $full -Encoding UTF8
        Write-Host "File stored in $full"
    }
}

#------------------------------------------------
# 1.2 Exception checking wrapper for logon_log
#------------------------------------------------
function chkLoginEvt {
    Param([string]$username)

    try {
        logon_log -username $username
    }
    catch {
        Write-Host "Error: $_" -ForegroundColor Yellow
    }
}

#------------------------------------------------
# 1.3 Search user, unlock/delete, login report
#------------------------------------------------
function search_user {

    Write-Host ""
    Write-Host "Search for domain user.." 
    $searchName = Read-Host "User Name :"

    $users = Get-ADUser -Filter "SamAccountName -like '$searchName'" -Properties whenCreated,DistinguishedName,MemberOf,LastLogonDate,PasswordExpired,userAccountControl,LockedOut

    if (!$users) {
        Write-Host "No matched user found." -ForegroundColor Yellow
        return
    }

    if ($users.Count -gt 1) {
        Write-Host "Multiple users will be listed." -ForegroundColor Cyan
    }

    foreach ($u in $users) {

        Write-Host ""
        $u | Select-Object `
            Name,
            whenCreated,
            DistinguishedName,
            MemberOf,
            LastLogonDate,
            PasswordExpired,
            userAccountControl | Format-List

        # Check locked
        if ($u.LockedOut) {
            Write-Host ""
            Write-Host "$($u.SamAccountName) is locked."
            $ansUnlock = Read-YN "Unlock? [Y/N] : "
            if ($ansUnlock -eq "Y") {
                Unlock-ADAccount -Identity $u.SamAccountName
                Write-Host "$($u.SamAccountName) unlocked."
            }
        }

        # Delete?
        $ansDel = Read-YN "Delete User?[Y/N] : "
        if ($ansDel -eq "Y") {
            Remove-ADUser -Identity $u.SamAccountName -Confirm:$false
            Write-Host "User $($u.SamAccountName) deleted."
            continue  # no login report if deleted
        }

        # Login report?
        $ansRep = Read-YN "List Login Report?[Y/N] : "
        if ($ansRep -eq "Y") {
            chkLoginEvt -username $u.SamAccountName
        }
    }
}

<# ------------------ PART 2 : USER MANAGEMENT ------------------ #>

#------------------------------------------------
# 2.1 Create security group
#------------------------------------------------
function new_secgp {

    $gname = Read-Host "New Group Name :"

    if (Get-ADGroup -Filter "Name -eq '$gname'" -ErrorAction SilentlyContinue) {
        Write-Host "WARNING: Security Group $gname already exists in the Domain." -ForegroundColor Yellow
        return
    }

    Write-Host "Choose Group Scope :"
    Write-Host "[1] DomainLocal"
    Write-Host "[2] Global"
    Write-Host "[3] Universal"

    $scope = $null
    while (-not $scope) {
        $s = Read-Host "Choose group scope :"
        switch ($s) {
            "1" { $scope = "DomainLocal" }
            "2" { $scope = "Global" }
            "3" { $scope = "Universal" }
            default { Write-Host "Invalid option. Please enter 1, 2 or 3." -ForegroundColor Yellow }
        }
    }

    $desc = Read-Host "Enter group description :"

    New-ADGroup -Name $gname -GroupScope $scope -GroupCategory Security -Description $desc
    Write-Host "$gname Created." -ForegroundColor Yellow
}

#------------------------------------------------
# 2.2 Search security group (with wildcard)
#------------------------------------------------
function search_group {
    $g = Read-Host "Group Name :"
    $groups = Get-ADGroup -Filter "Name -like '$g'" -ErrorAction SilentlyContinue

    if (!$groups) {
        Write-Host "No matched security group found." -ForegroundColor Yellow
        return
    }

    $groups | Select-Object Name,GroupScope,Description,whenCreated | Format-List
}

#------------------------------------------------
# 2.3 List all security groups
#------------------------------------------------
function list_group {
    Get-ADGroup -Filter * | Select-Object Name,GroupScope,Description | Format-Table
}

#------------------------------------------------
# Helper: menu for assigning group to a user
#------------------------------------------------
function group_assign_menu {
    param(
        [string]$username
    )

    while ($true) {
        Write-Host ""
        Write-Host "More security group information:"
        Write-Host "[1] Search Group"
        Write-Host "[2] List Group"
        Write-Host "(Press 'B' to Go Back)"
        $opt = Read-Host "Enter the administrative task no. : "

        switch ($opt.ToUpper()) {
            "1" { search_group }
            "2" { list_group }
            "B" { return }
            default { Write-Host "Invalid option." -ForegroundColor Yellow }
        }
    }
}

#------------------------------------------------
# 2.4 Add user to security group
#------------------------------------------------
function add_to_group {
    Param([string]$username)

    while ($true) {
        $ans = Read-YN "Add $username to a security group?[Y/N] : "
        if ($ans -eq "N") { break }

        $gname = Read-Host "Security Group to be joined: "
        $grp = Get-ADGroup -Filter "Name -eq '$gname'" -ErrorAction SilentlyContinue

        if (!$grp) {
            Write-Host "Not matching search criteria." -ForegroundColor Yellow
            group_assign_menu -username $username
        }
        else {
            try {
                Add-ADGroupMember -Identity $grp -Members $username -ErrorAction Stop
                Write-Host "$username is added to $gname" -ForegroundColor Yellow
            }
            catch {
                Write-Host "Failed to add user to group: $_" -ForegroundColor Yellow
            }
        }
    }
}

#------------------------------------------------
# 2.5 Create an OU
#------------------------------------------------
function new_ou {
    $ouName = Read-Host "New OU Name :"
    $exists = Get-ADOrganizationalUnit -Filter "Name -eq '$ouName'" -ErrorAction SilentlyContinue
    if ($exists) {
        Write-Host "WARNING: OU $ouName already exists in the Domain." -ForegroundColor Yellow
        return
    }
    New-ADOrganizationalUnit -Name $ouName
    Write-Host "OU $ouName Created." -ForegroundColor Yellow
}

#------------------------------------------------
# 2.6 Search OU
#------------------------------------------------
function search_ou {
    $name = Read-Host "Name of Organizational Unit: "
    $ous = Get-ADOrganizationalUnit -Filter "Name -like '$name'" -ErrorAction SilentlyContinue
    if (!$ous) {
        Write-Host "No matched Organizational Unit found." -ForegroundColor Yellow
        return
    }
    $ous | Select-Object Name,DistinguishedName,whenCreated | Format-List
}

#------------------------------------------------
# 2.7 List all OU
#------------------------------------------------
function list_ou {
    Get-ADOrganizationalUnit -Filter * | Select-Object Name,DistinguishedName | Format-Table
}

#------------------------------------------------
# Helper: menu for OU operations while assigning
#------------------------------------------------
function ou_assign_menu {
    param([string]$username)

    while ($true) {
        Write-Host ""
        Write-Host "[1] Search OU"
        Write-Host "[2] List OU"
        Write-Host "(Press 'B' to Go Back)"
        $opt = Read-Host "Enter the administrative task no. : "

        switch ($opt.ToUpper()) {
            "1" { search_ou }
            "2" { list_ou }
            "B" { return }
            default { Write-Host "Invalid option." -ForegroundColor Yellow }
        }
    }
}

#------------------------------------------------
# 2.8 Add user to OU (move object)
#------------------------------------------------
function add_to_ou {
    Param([string]$username)

    while ($true) {
        $ans = Read-YN "Add $username to an Organizational Unit?[Y/N] : "
        if ($ans -eq "N") { break }

        $ouName = Read-Host "Name of Organizational Unit: "
        $ou = Get-ADOrganizationalUnit -Filter "Name -eq '$ouName'" -ErrorAction SilentlyContinue

        if (!$ou) {
            Write-Host "No matched Organizational Unit found." -ForegroundColor Yellow
            ou_assign_menu -username $username
        }
        else {
            $userObj = Get-ADUser -Identity $username
            Move-ADObject -Identity $userObj.DistinguishedName -TargetPath $ou.DistinguishedName
            Write-Host "Successfully added user '$username' to OU '$($ou.DistinguishedName)'" -ForegroundColor Yellow
        }
    }
}

#------------------------------------------------
# 2.9 Create a user and ask for group & OU
#------------------------------------------------
function new_user {

    Write-Host ""
    Write-Host "[ New User ]"

    $uname = Read-Host "Username : "
    Write-Host ""
    Write-Host "New username checking ..."
    $existing = Get-ADUser -Filter "SamAccountName -eq '$uname'" -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host ""
        Write-Host "WARNING: User Account $uname already exists in the Domain" -ForegroundColor Yellow
        return
    }

    Write-Host "Username accepted."
    $password = Read-Host "Input Password: " -AsSecureString

    New-ADUser -Name $uname -SamAccountName $uname -AccountPassword $password -Enabled $true -PasswordNeverExpires $true

    Write-Host ""
    Write-Host "[ $uname created ]" -ForegroundColor Yellow

    add_to_group -username $uname
    add_to_ou    -username $uname
}

#------------------------------------------------
# 2.10 Manage existing security group
#------------------------------------------------
function manage_group {

    $gname = Read-Host "Name of the security group: "
    $grp = Get-ADGroup -Filter "Name -eq '$gname'" -ErrorAction SilentlyContinue
    if (!$grp) {
        Write-Host "No matched security group found." -ForegroundColor Yellow
        return
    }

    while ($true) {
        Write-Host "[1] Member Add"
        Write-Host "[2] Member Delete"
        Write-Host "[3] Remove Group"
        $opt = Read-Host "Enter the administrative task no. : "

        switch ($opt) {
            "1" {
                $u = Read-Host "Username: "
                try {
                    Add-ADGroupMember -Identity $gname -Members $u -ErrorAction Stop
                    Write-Host "Successfully added user '$u' to group '$gname'" -ForegroundColor Yellow
                }
                catch {
                    Write-Host "Error adding member: $_" -ForegroundColor Yellow
                }
            }
            "2" {
                $u = Read-Host "Username: "
                try {
                    Remove-ADGroupMember -Identity $gname -Members $u -Confirm:$false -ErrorAction Stop
                    Write-Host "User '$u' has been deleted from group '$gname'" -ForegroundColor Yellow
                }
                catch {
                    Write-Host "Error removing member: $_" -ForegroundColor Yellow
                }
            }
            "3" {
                Remove-ADGroup -Identity $gname -Confirm:$false
                Write-Host "Group '$gname' removed." -ForegroundColor Yellow
                return
            }
            default { Write-Host "Invalid option." -ForegroundColor Yellow }
        }
    }
}

#------------------------------------------------
# 2.11 Manage existing OU
#------------------------------------------------
function manage_ou {

    $ouName = Read-Host "Name of Organizational Unit: "
    $ou = Get-ADOrganizationalUnit -Filter "Name -eq '$ouName'" -ErrorAction SilentlyContinue
    if (!$ou) {
        Write-Host "No matched Organizational Unit found." -ForegroundColor Yellow
        return
    }

    while ($true) {
        Write-Host "[1] Member Add"
        Write-Host "[2] Member Delete"
        Write-Host "[3] Remove OU"
        $opt = Read-Host "Enter the administrative task no. : "

        switch ($opt) {
            "1" {
                $u = Read-Host "Username: "
                $userObj = Get-ADUser -Identity $u -ErrorAction SilentlyContinue
                if (!$userObj) {
                    Write-Host "User not found." -ForegroundColor Yellow
                } else {
                    Move-ADObject -Identity $userObj.DistinguishedName -TargetPath $ou.DistinguishedName
                    Write-Host "Successfully added user '$u' to OU '$($ou.DistinguishedName)'" -ForegroundColor Yellow
                }
            }
            "2" {
                $u = Read-Host "Username: "
                $userObj = Get-ADUser -Identity $u -ErrorAction SilentlyContinue
                if (!$userObj) {
                    Write-Host "User not found." -ForegroundColor Yellow
                } else {
                    # Move back to domain root container
                    Move-ADObject -Identity $userObj.DistinguishedName -TargetPath $global:dn
                    Write-Host "User '$u' has been deleted from OU '$($ou.DistinguishedName)'" -ForegroundColor Yellow
                }
            }
            "3" {
                Remove-ADOrganizationalUnit -Identity $ou.DistinguishedName -Confirm:$false
                Write-Host "OU '$($ou.DistinguishedName)' removed." -ForegroundColor Yellow
                return
            }
            default { Write-Host "Invalid option." -ForegroundColor Yellow }
        }
    }
}

#------------------------------------------------
# 2.12 Print layout for Security Group & OU Management
#------------------------------------------------
function management_gp_ou {

    while ($true) {
        Write-Host ""
        Write-Host "[1] Manage Group"
        Write-Host "[2] Manage OU"
        Write-Host "(Press 'B' to Go Back)"
        $opt = Read-Host "Enter the administrative task no. : "

        switch ($opt.ToUpper()) {
            "1" { manage_group }
            "2" { manage_ou }
            "B" { return }
            default { Write-Host "Invalid option." -ForegroundColor Yellow }
        }
    }
}

<# ------------------ PART 3 & 4 OUTPUT CHOICES ------------------ #>

#------------------------------------------------
# Menu Choice 1: Domain User Report
#------------------------------------------------
function output_choice1 {
    search_user
}

#------------------------------------------------
# Menu Choice 2: User Management
#------------------------------------------------
function output_choice2 {

    while ($true) {
        Write-Host ""
        Write-Host "[1] New User"
        Write-Host "[2] Security Group & Organizational Unit Management"
        Write-Host "(Press 'B' to Go Back)"
        $opt = Read-Host "Enter the administrative task no. : "

        switch ($opt.ToUpper()) {
            "1" { new_user }
            "2" { management_gp_ou }
            "B" { return }
            default { Write-Host "Invalid option." -ForegroundColor Yellow }
        }
    }
}

#------------------------------------------------
# Menu Choice 3: Check Stored Report
#------------------------------------------------
function output_choice3 {

    $defaultPath = "C:\Users\Administrator\Downloads\sssm-report"
    Write-Host ""
    Write-Host "The default path is $defaultPath\"
    if (!(Test-Path $defaultPath)) {
        Write-Host "Report folder not found."
        return
    }

    Write-Host "Report Folder:" -ForegroundColor Cyan
    $files = Get-ChildItem -Path $defaultPath -File
    $files | ForEach-Object { Write-Host $_.Name }

    $fname = Read-Host "`nReport to check: "
    if (-not $fname.EndsWith(".txt")) { $fname = "$fname.txt" }

    $full = Join-Path $defaultPath $fname

    if (!(Test-Path $full)) {
        Write-Host "Wrong file name or no stored report." -ForegroundColor Yellow
        return
    }

    Get-Content $full
}

<# ------------------ MAIN ------------------ #>

# Set global variable for storing checking item and domain info 
$global:computersname = (Get-ADComputer -Filter *).ForEach({$_.dnshostname})
$global:dn       = (Get-ADDomain).DistinguishedName
$global:dnsroot  = (Get-ADDomain).dnsroot

while ($true) {
    Clear-Host
    print_title
    print_basic_information
    print_menu

    $opt = Read-Host "Input option : "

    switch ($opt.ToUpper()) {
        "1" { output_choice1 }
        "2" { output_choice2 }
        "3" { output_choice3 }
        "C" { clear_sec_log }
        "Q" { break }
        default { Write-Host "Invalid Input." -ForegroundColor Yellow }
    }

    Write-Host ""
    Read-Host "Press <Enter> to continue..."
}
