<?php
/* Copyright (C) 2026 TOTP 2FA Module
 *
 * Mandatory 2FA with a grace period. Two categories: the "short deadline" groups
 * (e.g. subcontractors) and, optionally, all other users. The deadline starts at the
 * first login after the rule applies to the user, not when the admin switches it on.
 */

define('TOTP2FA_PARAM_SINCE', 'TOTP2FA_ENFORCE_SINCE');

/**
 * A setting of the obligation. Without Multi-Company it counts in every entity number
 * somebody logs in with, not only where it was saved.
 *
 * @param DoliDB $db   Database handler
 * @param string $name Constant
 * @return string
 */
function totp2fa_enforce_setting($db, $name)
{
    global $conf;

    if (isModEnabled('multicompany') || (int) $conf->entity === 1) {
        return getDolGlobalString($name);
    }
    $res = $db->query("SELECT ".$db->decrypt('value')." as value FROM ".MAIN_DB_PREFIX."const WHERE ".$db->decrypt('name')." = '".$db->escape($name)."' AND entity = 1");
    $row = $res ? $db->fetch_object($res) : null;

    return $row ? (string) $row->value : '';
}

/**
 * Grace period of a user in days, or null if 2FA is not mandatory for him
 *
 * @param DoliDB $db      Database handler
 * @param int    $user_id User id
 * @return int|null
 */
function totp2fa_enforce_days($db, $user_id)
{
    $groups = array_filter(array_map('intval', explode(',', totp2fa_enforce_setting($db, 'TOTP2FA_ENFORCE_SHORT_GROUPS'))));
    if ($groups) {
        $sql = "SELECT COUNT(*) as nb FROM ".MAIN_DB_PREFIX."usergroup_user";
        $sql .= " WHERE fk_user = ".(int) $user_id." AND fk_usergroup IN (".implode(',', $groups).")";
        $res = $db->query($sql);
        if ($res && $db->fetch_object($res)->nb > 0) {
            $days = totp2fa_enforce_setting($db, 'TOTP2FA_ENFORCE_SHORT_DAYS');
            return max(0, $days === '' ? 3 : (int) $days);
        }
    }
    if ((int) totp2fa_enforce_setting($db, 'TOTP2FA_ENFORCE_OTHERS')) {
        $days = totp2fa_enforce_setting($db, 'TOTP2FA_ENFORCE_OTHERS_DAYS');
        return max(0, $days === '' ? 14 : (int) $days);
    }
    return null;
}

/**
 * State of the obligation for a user who has not set up 2FA yet
 *
 * @param DoliDB $db      Database handler
 * @param int    $user_id User id
 * @return array{deadline:int,days_left:int,overdue:bool}|null null = nothing to do
 */
function totp2fa_enforce_state($db, $user_id)
{
    if (!isModEnabled('totp2fa') || (int) $user_id <= 0) {
        return null;
    }
    $days = totp2fa_enforce_days($db, $user_id);
    if ($days === null) {
        return null;
    }
    $res = $db->query("SELECT is_enabled FROM ".MAIN_DB_PREFIX."totp2fa_user_settings WHERE fk_user = ".(int) $user_id);
    $row = $res ? $db->fetch_object($res) : null;
    if ($row && $row->is_enabled) {
        totp2fa_enforce_reset($db, $user_id);
        return null;
    }

    $res = $db->query("SELECT value FROM ".MAIN_DB_PREFIX."user_param WHERE fk_user = ".(int) $user_id." AND param = '".TOTP2FA_PARAM_SINCE."'");
    $row = $res ? $db->fetch_object($res) : null;
    if ($row) {
        $since = (int) $row->value;
    } else {
        $since = dol_now();
        totp2fa_enforce_set($db, $user_id, $since);
    }
    $left = $since + $days * 86400 - dol_now();

    return array('deadline' => $since + $days * 86400, 'days_left' => max(0, (int) ceil($left / 86400)), 'overdue' => $left <= 0);
}

/**
 * Store the start of the grace period (0 = already over)
 *
 * @param DoliDB $db      Database handler
 * @param int    $user_id User id
 * @param int    $since   Timestamp
 * @return void
 */
function totp2fa_enforce_set($db, $user_id, $since)
{
    global $conf;

    totp2fa_enforce_reset($db, $user_id);
    $db->query("INSERT INTO ".MAIN_DB_PREFIX."user_param (fk_user, entity, param, value) VALUES (".(int) $user_id.", ".(int) $conf->entity.", '".TOTP2FA_PARAM_SINCE."', '".((int) $since)."')");
}

/**
 * Forget the start of the grace period (user 0 = all users)
 *
 * @param DoliDB $db      Database handler
 * @param int    $user_id User id
 * @return void
 */
function totp2fa_enforce_reset($db, $user_id)
{
    $sql = "DELETE FROM ".MAIN_DB_PREFIX."user_param WHERE param = '".TOTP2FA_PARAM_SINCE."'";
    if ($user_id > 0) {
        $sql .= " AND fk_user = ".(int) $user_id;
    }
    $db->query($sql);
}

/**
 * The user switched off (or renewed) his own 2FA: no second grace period
 *
 * @param DoliDB $db      Database handler
 * @param int    $user_id User id
 * @return void
 */
function totp2fa_enforce_expire($db, $user_id)
{
    if (totp2fa_enforce_days($db, $user_id) !== null) {
        totp2fa_enforce_set($db, $user_id, 0);
    }
}
