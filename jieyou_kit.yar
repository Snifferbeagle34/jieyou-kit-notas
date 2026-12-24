rule Phishing_Kit_Jieyou_Shell
{
    meta:
        author = "Sniffer Beagle"
        date = "2026-12-24"
        description = "HTML del kit de phishing Jieyou (Movistar AR, Vodafone IE)"
        note = "Falta probarla contra un conjunto grande de paginas legitimas"
    strings:
        $pow  = /window\.__\w{2,16}_POW_SEED__\s*=\s*"[0-9a-f]{32}"/
        $diff = /window\.__\w{2,16}_POW_DIFF__\s*=\s*\d/
        $site = /window\.__(\w{2,12}_)?OFFICIAL_WEBSITE__\s*=\s*"https?:/
        $home = /window\.__(\w{2,12}_)?RETURN_ALWAYS_HOME__\s*=\s*\d/
        $tpl  = "JIEYOUTEMPLATE-" ascii
        $css  = "原生 select 可控基线"
        $oaep = "OAEP message too long" ascii
    condition:
        filesize < 5MB and ($tpl or 3 of ($pow, $diff, $site, $home) or ($css and $oaep))
}
