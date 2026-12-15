using CyberGuard.UI;
using CyberGuard.UI.Services;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;

// Browser host. The API serves this app from the same origin, so API calls go to the
// app's own base address and the HttpOnly refresh-token cookie is sent automatically.
var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<CyberGuardApp>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");

builder.Services.AddSingleton(new ClientOptions { HostName = "Web" });
builder.Services.AddSingleton<IRefreshTokenStore, CookieRefreshTokenStore>();
builder.Services.AddCyberGuardUi(new Uri(builder.HostEnvironment.BaseAddress));

await builder.Build().RunAsync();
