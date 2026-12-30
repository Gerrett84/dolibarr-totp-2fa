<?php
/* Copyright (C) 2024 TOTP 2FA Module
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 */

/**
 * \file       admin/setup.php
 * \ingroup    totp2fa
 * \brief      Admin configuration page for TOTP 2FA module
 */

// Load Dolibarr environment
$res = 0;
if (!$res && file_exists("../../main.inc.php")) {
    $res = include "../../main.inc.php";
}
if (!$res && file_exists("../../../main.inc.php")) {
    $res = include "../../../main.inc.php";
}
if (!$res && file_exists("../../../../main.inc.php")) {
    $res = include "../../../../main.inc.php";
}
if (!$res) {
    die("Include of main fails");
}

require_once DOL_DOCUMENT_ROOT.'/core/lib/admin.lib.php';
require_once DOL_DOCUMENT_ROOT.'/core/class/html.form.class.php';
dol_include_once('/totp2fa/class/user2fa.class.php');
dol_include_once('/totp2fa/lib/totp2fa_enforce.lib.php');

// Security check
if (!$user->admin) {
    accessforbidden();
}

// Load translations
$langs->loadLangs(array("admin", "totp2fa@totp2fa"));

// Parameters
$action = GETPOST('action', 'aZ09');
$value = GETPOST('value', 'alpha');

/*
 * Actions
 */

// Dolibarr >= 22 has the login endpoint opt-in (API_ENABLE_LOGIN_API), older versions opt-out (API_DISABLE_LOGIN_API)
$apiLoginFile = DOL_DOCUMENT_ROOT.'/api/class/api_login.class.php';
$apiLoginOptIn = is_readable($apiLoginFile) && strpos(file_get_contents($apiLoginFile), 'API_ENABLE_LOGIN_API') !== false;

// Toggle the Dolibarr REST login endpoint (password-only, bypasses 2FA)
if ($action == 'set_api_login') {
    $disable = GETPOSTINT('disable') ? 1 : 0;
    if ($disable) {
        dolibarr_set_const($db, 'API_DISABLE_LOGIN_API', 1, 'chaine', 0, '', 0);
        dolibarr_del_const($db, 'API_ENABLE_LOGIN_API', 0);
    } else {
        dolibarr_del_const($db, 'API_DISABLE_LOGIN_API', 0);
        dolibarr_set_const($db, 'API_ENABLE_LOGIN_API', 1, 'chaine', 0, '', 0);
    }
    setEventMessages($langs->trans("SetupSaved"), null, 'mesgs');
    header("Location: ".$_SERVER["PHP_SELF"]);
    exit;
}

// Provision encryption key and migrate legacy secrets
if ($action == 'migrate_encryption') {
    if (User2FA::provisionKey($db)) {
        $tmp = new User2FA($db);
        $res = $tmp->migrateSecrets();
        $msg = $langs->trans("EncryptionMigrated", $res['migrated'], $res['already'], $res['failed']);
        setEventMessages($msg, null, $res['failed'] ? 'warnings' : 'mesgs');
    } else {
        setEventMessages($langs->trans("Error"), null, 'errors');
    }
}

// Mandatory 2FA
if ($action == 'set_enforce') {
    $groups = implode(',', array_filter(array_map('intval', (array) GETPOST('short_groups', 'array'))));
    $others = GETPOSTINT('others') ? 1 : 0;
    dolibarr_set_const($db, 'TOTP2FA_ENFORCE_SHORT_GROUPS', $groups, 'chaine', 0, '', $conf->entity);
    dolibarr_set_const($db, 'TOTP2FA_ENFORCE_SHORT_DAYS', (string) min(90, max(0, GETPOSTINT('short_days'))), 'chaine', 0, '', $conf->entity);
    dolibarr_set_const($db, 'TOTP2FA_ENFORCE_OTHERS', (string) $others, 'chaine', 0, '', $conf->entity);
    dolibarr_set_const($db, 'TOTP2FA_ENFORCE_OTHERS_DAYS', (string) min(90, max(0, GETPOSTINT('others_days'))), 'chaine', 0, '', $conf->entity);
    // Switched off completely: a later activation starts new grace periods
    if ($groups === '' && !$others) {
        totp2fa_enforce_reset($db, 0);
    }
    setEventMessages($langs->trans("SetupSaved"), null, 'mesgs');
}

// Trusted Device settings
if ($action == 'set_trusted_device') {
    $enabled = GETPOST('trusted_enabled', 'int');
    $days = GETPOST('trusted_days', 'int');

    // Validate days (1-90)
    if ($days < 1) $days = 1;
    if ($days > 90) $days = 90;

    dolibarr_set_const($db, "TOTP2FA_TRUSTED_DEVICE_ENABLED", $enabled, 'chaine', 0, '', $conf->entity);
    dolibarr_set_const($db, "TOTP2FA_TRUSTED_DEVICE_DAYS", $days, 'chaine', 0, '', $conf->entity);

    // Create table if not exists
    $sql = "CREATE TABLE IF NOT EXISTS ".MAIN_DB_PREFIX."totp2fa_trusted_devices (
        rowid           INTEGER AUTO_INCREMENT PRIMARY KEY,
        fk_user         INTEGER NOT NULL,
        device_hash     VARCHAR(64) NOT NULL,
        device_name     VARCHAR(255),
        ip_address      VARCHAR(45),
        user_agent      VARCHAR(512),
        trusted_until   DATETIME NOT NULL,
        date_creation   DATETIME NOT NULL,
        date_last_use   DATETIME,
        tms             TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY uk_user_device (fk_user, device_hash),
        KEY idx_user (fk_user),
        KEY idx_trusted_until (trusted_until)
    ) ENGINE=InnoDB";
    $db->query($sql);

    setEventMessages($langs->trans("SetupSaved"), null, 'mesgs');
}

// Clear expired trusted devices
if ($action == 'clear_expired') {
    $sql = "DELETE FROM ".MAIN_DB_PREFIX."totp2fa_trusted_devices WHERE trusted_until < NOW()";
    $db->query($sql);
    setEventMessages($langs->trans("ExpiredDevicesCleared"), null, 'mesgs');
}

// Clear all trusted devices
if ($action == 'clear_all_trusted') {
    $sql = "DELETE FROM ".MAIN_DB_PREFIX."totp2fa_trusted_devices";
    $db->query($sql);
    setEventMessages($langs->trans("AllTrustedDevicesCleared"), null, 'mesgs');
}

/*
 * View
 */

$page_name = "TOTP2FASetup";
llxHeader('', $langs->trans($page_name));

// Subheader
$linkback = '<a href="'.DOL_URL_ROOT.'/admin/modules.php?restore_lastsearch_values=1'.'">'.$langs->trans("BackToModuleList").'</a>';
print load_fiche_titre($langs->trans($page_name), $linkback, 'title_setup');

// Configuration header
$head = array();
$h = 0;

$head[$h][0] = dol_buildpath('/totp2fa/admin/setup.php', 1);
$head[$h][1] = $langs->trans('Settings');
$head[$h][2] = 'settings';
$h++;

$head[$h][0] = dol_buildpath('/totp2fa/admin/activity_log.php', 1);
$head[$h][1] = $langs->trans('ActivityLog');
$head[$h][2] = 'activitylog';
$h++;

$head[$h][0] = dol_buildpath('/totp2fa/admin/ip_management.php', 1);
$head[$h][1] = $langs->trans('IPManagement');
$head[$h][2] = 'ipmanagement';
$h++;

print dol_get_fiche_head($head, 'settings', '', -1, 'fa-shield-alt');

// These ways in ask for the password only, no login hook runs there
foreach (array('dav' => 'WebDAV', 'webservices' => 'SOAP WebServices') as $module => $label) {
    if (isModEnabled($module)) {
        print '<div class="warning">'.$langs->trans("PasswordOnlyAccessWarning", $label).'</div>';
    }
}

// Get statistics
$sql = "SELECT COUNT(*) as total FROM ".MAIN_DB_PREFIX."user WHERE entity IN (".getEntity('user').")";
$resql = $db->query($sql);
$obj = $db->fetch_object($resql);
$total_users = $obj->total;

$sql = "SELECT COUNT(DISTINCT fk_user) as total FROM ".MAIN_DB_PREFIX."totp2fa_user_settings WHERE is_enabled = 1";
$resql = $db->query($sql);
$obj = $db->fetch_object($resql);
$users_with_2fa = $obj->total;

$percentage = $total_users > 0 ? round(($users_with_2fa / $total_users) * 100, 1) : 0;

// Statistics box
print '<div class="div-table-responsive-no-min">';
print '<table class="noborder centpercent">';
print '<tr class="liste_titre">';
print '<td>'.$langs->trans("Statistics").'</td>';
print '<td class="right">'.$langs->trans("Value").'</td>';
print '</tr>';

// Module status
print '<tr class="oddeven">';
print '<td>'.$langs->trans("ModuleIsActive").'</td>';
print '<td class="right">';
print '<span class="badge badge-status4 badge-status">'.$langs->trans("Enabled").'</span>';
print '</td>';
print '</tr>';

// Total users
print '<tr class="oddeven">';
print '<td>'.$langs->trans("TotalUsers").'</td>';
print '<td class="right"><strong>'.$total_users.'</strong></td>';
print '</tr>';

// Users with 2FA
print '<tr class="oddeven">';
print '<td>'.$langs->trans("Users2FAEnabled").'</td>';
print '<td class="right">';
print '<strong>'.$users_with_2fa.'</strong>';
print ' <span style="color: #666;">('.$percentage.'%)</span>';
print '</td>';
print '</tr>';

print '</table>';
print '</div>';

print '<br>';

// Encryption status
$keyConfigured = (User2FA::getConfiguredKey($db) !== '');
$legacyCount = 0;
$resql = $db->query("SELECT COUNT(*) as cnt FROM ".MAIN_DB_PREFIX."totp2fa_user_settings WHERE secret NOT LIKE 'v2:%'");
if ($resql) {
    $legacyCount = (int) $db->fetch_object($resql)->cnt;
}
print '<div class="div-table-responsive-no-min">';
print '<table class="noborder centpercent">';
print '<tr class="liste_titre"><td colspan="2">'.$langs->trans("EncryptionKeyTitle").'</td></tr>';
print '<tr class="oddeven"><td>';
if ($keyConfigured && $legacyCount == 0) {
    print '<span class="badge badge-status4 badge-status">OK</span> '.$langs->trans("EncryptionKeyOk");
} else {
    print '<span class="badge badge-status8 badge-status">!</span> ';
    print $keyConfigured ? $langs->trans("EncryptionLegacySecrets", $legacyCount) : $langs->trans("EncryptionKeyMissing");
}
print '</td><td class="right">';
if (!$keyConfigured || $legacyCount > 0) {
    print '<form method="post" action="'.$_SERVER["PHP_SELF"].'">';
    print '<input type="hidden" name="token" value="'.newToken().'">';
    print '<input type="hidden" name="action" value="migrate_encryption">';
    print '<input type="submit" class="button" value="'.dol_escape_htmltag($langs->trans("EncryptionMigrateButton")).'">';
    print '</form>';
}
print '</td></tr>';
print '</table></div><br>';

// REST API login
if (isModEnabled('api')) {
    $apiLoginDisabled = $apiLoginOptIn ? !getDolGlobalInt('API_ENABLE_LOGIN_API') : (getDolGlobalInt('API_DISABLE_LOGIN_API') > 0);
    print '<div class="div-table-responsive-no-min">';
    print '<table class="noborder centpercent">';
    print '<tr class="liste_titre"><td colspan="2">'.$langs->trans("ApiLoginTitle").'</td></tr>';
    print '<tr class="oddeven"><td>';
    if ($apiLoginDisabled) {
        print '<span class="badge badge-status4 badge-status">OK</span> '.$langs->trans("ApiLoginDisabled");
    } else {
        print '<span class="badge badge-status8 badge-status">!</span> '.$langs->trans("ApiLoginEnabledWarning");
    }
    print '</td><td class="right">';
    print '<form method="post" action="'.$_SERVER["PHP_SELF"].'">';
    print '<input type="hidden" name="token" value="'.newToken().'">';
    print '<input type="hidden" name="action" value="set_api_login">';
    print '<input type="hidden" name="disable" value="'.($apiLoginDisabled ? 0 : 1).'">';
    print '<input type="submit" class="button" value="'.dol_escape_htmltag($langs->trans($apiLoginDisabled ? "ApiLoginEnable" : "ApiLoginDisable")).'">';
    print '</form>';
    print '</td></tr>';
    print '</table></div><br>';
}

// Configuration options
print '<div class="div-table-responsive-no-min">';
print '<table class="noborder centpercent">';
print '<tr class="liste_titre">';
print '<td>'.$langs->trans("Parameters").'</td>';
print '<td class="center">'.$langs->trans("Value").'</td>';
print '</tr>';

// Information message
print '<tr class="oddeven">';
print '<td colspan="2">';
print '<div class="info">';
print $langs->trans("TOTP2FADescription");
print '</div>';
print '</td>';
print '</tr>';

print '</table>';
print '</div>';

print '<br>';

// Security information
print '<div class="div-table-responsive-no-min">';
print '<table class="noborder centpercent">';
print '<tr class="liste_titre">';
print '<td>'.$langs->trans("SecuritySettings").'</td>';
print '<td class="center">'.$langs->trans("Information").'</td>';
print '</tr>';

print '<tr class="oddeven">';
print '<td>'.$langs->trans("EnhancedSecurity").'</td>';
print '<td>';
print '<ul>';
print '<li>'.$langs->trans("2FABenefit1").'</li>';
print '<li>'.$langs->trans("2FABenefit2").'</li>';
print '<li>'.$langs->trans("2FABenefit3").'</li>';
print '<li>'.$langs->trans("2FABenefit4").'</li>';
print '</ul>';
print '</td>';
print '</tr>';

print '<tr class="oddeven">';
print '<td>'.$langs->trans("CompatibleApps").'</td>';
print '<td>';
print '<ul>';
print '<li>'.$langs->trans("GoogleAuthenticator").'</li>';
print '<li>'.$langs->trans("ApplePasswords").'</li>';
print '<li>'.$langs->trans("MicrosoftAuthenticator").'</li>';
print '<li>'.$langs->trans("Authy").'</li>';
print '<li>'.$langs->trans("OtherTOTPApps").'</li>';
print '</ul>';
print '</td>';
print '</tr>';

print '</table>';
print '</div>';

print '<br>';

// Help section
print '<div class="info">';
print '<strong>'.$langs->trans("HowToSetup2FA").'</strong><br>';
print '<ol>';
print '<li>'.$langs->trans("Step1").'</li>';
print '<li>'.$langs->trans("Step2").'</li>';
print '<li>'.$langs->trans("Step3").'</li>';
print '<li>'.$langs->trans("Step4").'</li>';
print '</ol>';
print '<p><strong>'.$langs->trans("WhatIfLosePhone").'</strong><br>';
print $langs->trans("UsePrintedBackupCodes").'<br>';
print $langs->trans("ContactAdministrator").'</p>';
print '</div>';

print '<br>';

// Trusted Device Settings
$trustedEnabled = getDolGlobalInt('TOTP2FA_TRUSTED_DEVICE_ENABLED', 0);
$trustedDays = getDolGlobalInt('TOTP2FA_TRUSTED_DEVICE_DAYS', 30);

// Mandatory 2FA
$groupList = array();
$resql = $db->query("SELECT rowid, nom FROM ".MAIN_DB_PREFIX."usergroup WHERE entity IN (".getEntity('usergroup').") ORDER BY nom");
while ($resql && ($obj = $db->fetch_object($resql))) {
    $groupList[$obj->rowid] = $obj->nom;
}
$form = new Form($db);
$selected = array_filter(array_map('intval', explode(',', getDolGlobalString('TOTP2FA_ENFORCE_SHORT_GROUPS'))));

print '<form method="post" action="'.$_SERVER["PHP_SELF"].'">';
print '<input type="hidden" name="token" value="'.newToken().'">';
print '<input type="hidden" name="action" value="set_enforce">';
print '<div class="div-table-responsive-no-min">';
print '<table class="noborder centpercent">';
print '<tr class="liste_titre"><td colspan="2">'.$langs->trans("EnforceTitle").'</td></tr>';
print '<tr class="oddeven"><td class="titlefield">'.$langs->trans("EnforceShortGroups").'</td><td>';
print $form->multiselectarray('short_groups', $groupList, $selected, 0, 0, 'minwidth300');
print '</td></tr>';
print '<tr class="oddeven"><td>'.$langs->trans("EnforceShortDays").'</td><td><input type="number" min="0" max="90" class="width50" name="short_days" value="'.getDolGlobalInt('TOTP2FA_ENFORCE_SHORT_DAYS', 3).'"></td></tr>';
print '<tr class="oddeven"><td>'.$langs->trans("EnforceOthers").'</td><td><input type="checkbox" name="others" value="1"'.(getDolGlobalInt('TOTP2FA_ENFORCE_OTHERS') ? ' checked' : '').'></td></tr>';
print '<tr class="oddeven"><td>'.$langs->trans("EnforceOthersDays").'</td><td><input type="number" min="0" max="90" class="width50" name="others_days" value="'.getDolGlobalInt('TOTP2FA_ENFORCE_OTHERS_DAYS', 14).'"></td></tr>';
print '<tr class="oddeven"><td colspan="2"><span class="opacitymedium">'.$langs->trans("EnforceHelp").'</span></td></tr>';
print '</table></div>';
print '<div class="center"><input type="submit" class="button" value="'.$langs->trans("Save").'"></div>';
print '</form><br>';

// Count trusted devices
$trustedDevicesCount = 0;
$sql = "SELECT COUNT(*) as cnt FROM ".MAIN_DB_PREFIX."totp2fa_trusted_devices WHERE trusted_until > NOW()";
$resql = $db->query($sql);
if ($resql) {
    $obj = $db->fetch_object($resql);
    $trustedDevicesCount = $obj->cnt;
}

print '<div class="div-table-responsive-no-min">';
print '<table class="noborder centpercent">';
print '<tr class="liste_titre">';
print '<td colspan="2">'.$langs->trans("TrustedDeviceSettings").'</td>';
print '</tr>';

print '<tr class="oddeven">';
print '<td colspan="2">';
print '<form method="post" action="'.$_SERVER["PHP_SELF"].'">';
print '<input type="hidden" name="token" value="'.newToken().'">';
print '<input type="hidden" name="action" value="set_trusted_device">';

print '<table class="nobordernopadding">';

// Enable/Disable
print '<tr>';
print '<td style="padding: 8px 0;"><strong>'.$langs->trans("EnableTrustedDevices").'</strong></td>';
print '<td style="padding: 8px 0;">';
print '<select name="trusted_enabled" class="flat">';
print '<option value="0"'.($trustedEnabled == 0 ? ' selected' : '').'>'.$langs->trans("No").'</option>';
print '<option value="1"'.($trustedEnabled == 1 ? ' selected' : '').'>'.$langs->trans("Yes").'</option>';
print '</select>';
print '</td>';
print '</tr>';

// Days
print '<tr>';
print '<td style="padding: 8px 0;"><strong>'.$langs->trans("TrustDeviceForDays").'</strong></td>';
print '<td style="padding: 8px 0;">';
print '<input type="number" name="trusted_days" value="'.$trustedDays.'" min="1" max="90" class="flat" style="width: 80px;"> ';
print $langs->trans("Days").' <span style="color: #666;">(1-90)</span>';
print '</td>';
print '</tr>';

print '<tr>';
print '<td style="padding: 8px 0;"></td>';
print '<td style="padding: 8px 0;">';
print '<input type="submit" class="button button-save" value="'.$langs->trans("Save").'">';
print '</td>';
print '</tr>';

print '</table>';
print '</form>';
print '</td>';
print '</tr>';

// Description
print '<tr class="oddeven">';
print '<td>'.$langs->trans("Description").'</td>';
print '<td>';
print '<div style="color: #666; font-size: 13px;">';
print $langs->trans("TrustedDeviceDescription");
if (empty($langs->tab_translate["TrustedDeviceDescription"])) {
    print 'Wenn aktiviert, können Benutzer ihr Gerät als "vertrauenswürdig" markieren. ';
    print 'Für die eingestellte Anzahl an Tagen wird keine erneute 2FA-Code-Eingabe benötigt.';
}
print '</div>';
print '</td>';
print '</tr>';

// Current trusted devices count
print '<tr class="oddeven">';
print '<td>'.$langs->trans("ActiveTrustedDevices").'</td>';
print '<td>';
print '<strong>'.$trustedDevicesCount.'</strong> ';
if ($trustedDevicesCount > 0) {
    print '<a href="'.$_SERVER["PHP_SELF"].'?action=clear_expired&token='.newToken().'" class="button buttongen" style="margin-left: 10px;" onclick="return confirm(\''.$langs->trans("ConfirmClearExpired").'\');">';
    print $langs->trans("ClearExpired");
    print '</a> ';
    print '<a href="'.$_SERVER["PHP_SELF"].'?action=clear_all_trusted&token='.newToken().'" class="button buttongen" style="margin-left: 5px;" onclick="return confirm(\''.$langs->trans("ConfirmClearAllTrusted").'\');">';
    print $langs->trans("ClearAll");
    print '</a>';
}
print '</td>';
print '</tr>';

print '</table>';
print '</div>';

// Detailed list of trusted devices
if ($trustedDevicesCount > 0) {
    print '<br>';
    print '<div class="div-table-responsive-no-min">';
    print '<table class="noborder centpercent">';
    print '<tr class="liste_titre">';
    print '<td>ID</td>';
    print '<td>'.$langs->trans("User").'</td>';
    print '<td>'.$langs->trans("Device").'</td>';
    print '<td>'.$langs->trans("IPAddress").'</td>';
    print '<td>'.$langs->trans("ValidUntil").'</td>';
    print '<td>'.$langs->trans("LastUsed").'</td>';
    print '</tr>';

    $sql = "SELECT td.rowid, td.device_name, td.ip_address, td.trusted_until, td.date_last_use, td.date_creation,";
    $sql .= " u.login, u.firstname, u.lastname";
    $sql .= " FROM ".MAIN_DB_PREFIX."totp2fa_trusted_devices as td";
    $sql .= " LEFT JOIN ".MAIN_DB_PREFIX."user as u ON td.fk_user = u.rowid";
    $sql .= " WHERE td.trusted_until > NOW()";
    $sql .= " ORDER BY td.trusted_until DESC";

    $resql = $db->query($sql);
    if ($resql) {
        while ($obj = $db->fetch_object($resql)) {
            // Calculate remaining days
            $trustedUntil = new DateTime($obj->trusted_until);
            $now = new DateTime();
            $diff = $now->diff($trustedUntil);
            $remainingDays = $diff->days;
            if ($diff->invert) $remainingDays = 0;

            // Format username
            $username = $obj->login;
            if (!empty($obj->firstname) || !empty($obj->lastname)) {
                $username .= ' ('.trim($obj->firstname.' '.$obj->lastname).')';
            }

            print '<tr class="oddeven">';
            print '<td>'.$obj->rowid.'</td>';
            print '<td>'.htmlspecialchars($username).'</td>';
            print '<td>'.htmlspecialchars($obj->device_name).'</td>';
            print '<td>'.htmlspecialchars($obj->ip_address).'</td>';
            print '<td>';
            print dol_print_date($db->jdate($obj->trusted_until), 'dayhour');
            print ' <span style="color: '.($remainingDays <= 3 ? '#f00' : '#666').'; font-size: 12px;">('.$remainingDays.' '.$langs->trans("Days").')</span>';
            print '</td>';
            print '<td>';
            if (!empty($obj->date_last_use)) {
                print dol_print_date($db->jdate($obj->date_last_use), 'dayhour');
            } else {
                print '<span style="color: #999;">-</span>';
            }
            print '</td>';
            print '</tr>';
        }
    }

    print '</table>';
    print '</div>';
}

// Page end
print dol_get_fiche_end();

llxFooter();
$db->close();
