namespace SentinelWorkbench.Common;

public static class Spelling
{
    /// <summary>The known name that this one is most likely a misspelling of, or null when none is close.</summary>
    public static string? Closest(string name, IReadOnlyCollection<string> known) =>
        known.FirstOrDefault(k => k.Equals(name, StringComparison.OrdinalIgnoreCase))
        ?? known.Where(k => Math.Abs(k.Length - name.Length) <= 2 && Distance(k, name) <= (k.Length > 4 ? 2 : 1)).MinBy(k => Distance(k, name));

    /// <summary>How many letters have to be added, removed or changed to turn one into the other.</summary>
    private static int Distance(string a, string b)
    {
        var row = Enumerable.Range(0, b.Length + 1).ToArray();
        for (var i = 1; i <= a.Length; i++)
        {
            var previous = row[0];
            row[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                var above = row[j];
                row[j] = Math.Min(Math.Min(row[j] + 1, row[j - 1] + 1), previous + (a[i - 1] == b[j - 1] ? 0 : 1));
                previous = above;
            }
        }

        return row[b.Length];
    }
}
