rule Android_SMS_Permissions
{
    meta:
        description = "Manifest requests multiple SMS permissions"
        severity = "medium"
        category = "android_permissions"
    strings:
        $p1 = "android.permission.SEND_SMS" ascii wide
        $p2 = "android.permission.READ_SMS" ascii wide
        $p3 = "android.permission.RECEIVE_SMS" ascii wide
    condition:
        2 of them
}

rule Android_Overlay_Accessibility_Install_Permissions
{
    meta:
        description = "Manifest combines overlay, accessibility-service and package-install permissions"
        severity = "medium"
        category = "android_permissions"
    strings:
        $o = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $a = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
        $i = "android.permission.REQUEST_INSTALL_PACKAGES" ascii wide
    condition:
        all of them
}

rule Android_Device_Admin
{
    meta:
        description = "Manifest declares device administrator capability"
        severity = "low"
        category = "android_permissions"
    strings:
        $a = "android.permission.BIND_DEVICE_ADMIN" ascii wide
        $b = "android.app.action.DEVICE_ADMIN_ENABLED" ascii wide
    condition:
        any of them
}

rule Android_Dex_SMS_Sending
{
    meta:
        description = "DEX code references SmsManager.sendTextMessage"
        severity = "medium"
        category = "android_code"
    strings:
        $sms = "Landroid/telephony/SmsManager;" ascii
        $send = "sendTextMessage" ascii
    condition:
        uint32(0) == 0x0a786564 and all of them
}

rule Android_Dex_Dynamic_Code_Loading
{
    meta:
        description = "DEX code references dynamic class loaders (also used by legitimate libraries)"
        severity = "low"
        category = "android_code"
    strings:
        $a = "Ldalvik/system/DexClassLoader;" ascii
        $b = "Ldalvik/system/InMemoryDexClassLoader;" ascii
    condition:
        uint32(0) == 0x0a786564 and any of them
}