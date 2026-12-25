package com.artemon.splitwire;

import org.json.JSONArray;

import java.util.regex.Pattern;

/** Compares package names with the entries of a split. */
final class Apps {
    private Apps() {}

    static boolean match(JSONArray entries, String name) {
        for (int i = 0; i < entries.length(); i++) {
            if (match(entries.optString(i), name)) {
                return true;
            }
        }
        return false;
    }

    /** An entry is a package name, with * for any part. */
    static boolean match(String entry, String name) {
        if (entry.indexOf('*') < 0) {
            return entry.equalsIgnoreCase(name);
        }
        StringBuilder p = new StringBuilder();
        for (String part : entry.split("\\*", -1)) {
            p.append(Pattern.quote(part)).append(".*");
        }
        p.setLength(p.length() - 2);
        return Pattern.compile(p.toString(), Pattern.CASE_INSENSITIVE).matcher(name).matches();
    }
}
