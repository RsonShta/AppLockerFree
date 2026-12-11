namespace AppLocker.Data.Items;

public class ProtectedItemRow
{
    public int Id { get; set; }

    public string Path { get; set; } = "";

    public bool IsFolder { get; set; }

    public DateTimeOffset AddedUtc { get; set; }
}

public class UnlockedFileRow
{
    public string PlainPath { get; set; } = "";

    public int ItemId { get; set; }

    public DateTimeOffset UnlockedUtc { get; set; }
}