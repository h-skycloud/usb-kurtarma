using System.Globalization;

internal static class UsbText
{
    private static bool turkish = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "tr";

    internal static string Text(string turkishText, string englishText)
    {
        return turkish ? turkishText : englishText;
    }

    internal static void ToggleLanguage()
    {
        turkish = !turkish;
    }
}
