package projectsindsa;

import java.util.regex.Pattern;

public class URLValidator {
    private static final Pattern URL_PATTERN = Pattern.compile(
        "^(https?|ftp)://[\\w.-]+(?:\\.[\\w.-]+)+(?::\\d+)?(?:/[^\\s]*)?$",// [\\w.-]-it means all the typeble characters 
        Pattern.CASE_INSENSITIVE 
    );

    public static boolean isValidURL(String url) {
        if (url == null) return false;
        return URL_PATTERN.matcher(url.trim()).matches();// trim - trims the before and after 
    }
}