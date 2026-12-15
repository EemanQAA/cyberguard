namespace CyberGuard.UI.Services;

public record Toast(Guid Id, string Message, string Kind);

/// <summary>Small notification queue shown in the corner by the Toasts component.</summary>
public sealed class ToastService
{
    private readonly List<Toast> _items = new();

    public event Action? Changed;
    public IReadOnlyList<Toast> Items => _items;

    public void Success(string message) => Show(message, "success");
    public void Error(string message) => Show(message, "error");
    public void Info(string message) => Show(message, "info");

    public void Dismiss(Guid id)
    {
        _items.RemoveAll(t => t.Id == id);
        Changed?.Invoke();
    }

    private void Show(string message, string kind)
    {
        var toast = new Toast(Guid.NewGuid(), message, kind);
        _items.Add(toast);
        Changed?.Invoke();
        _ = Task.Delay(kind == "error" ? 7000 : 4000).ContinueWith(_ => Dismiss(toast.Id));
    }
}
