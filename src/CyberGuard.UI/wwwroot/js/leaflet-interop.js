// Leaflet + OpenStreetMap helper used by LeafletMap.razor (design doc 10.3).
window.cyberguardMap = (function () {
    const maps = {};
    return {
        show: function (id, lat, lng, popup) {
            if (typeof L === "undefined") { throw new Error("Leaflet not loaded"); }
            const el = document.getElementById(id);
            if (!el) { return; }
            if (maps[id]) { maps[id].remove(); }
            const map = L.map(el, { scrollWheelZoom: false }).setView([lat, lng], 6);
            // Keyless tile servers, tried in order. tile.openstreetmap.org blocks some local apps
            // ("Access blocked") and CARTO now needs an API key, so Esri's free street map comes first;
            // if its tiles fail to load we switch once to OpenStreetMap.
            const providers = [
                {
                    url: "https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}",
                    options: { maxZoom: 18, attribution: "Tiles &copy; Esri &mdash; Esri, HERE, Garmin, &copy; OpenStreetMap contributors" }
                },
                {
                    url: "https://tile.openstreetmap.org/{z}/{x}/{y}.png",
                    options: { maxZoom: 18, attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors' }
                }
            ];
            let current = 0, failures = 0;
            let layer = L.tileLayer(providers[0].url, providers[0].options).addTo(map);
            const onError = function () {
                failures++;
                if (failures >= 3 && current < providers.length - 1) {
                    current++;
                    failures = 0;
                    map.removeLayer(layer);
                    layer = L.tileLayer(providers[current].url, providers[current].options).addTo(map);
                    layer.on("tileerror", onError);
                }
            };
            layer.on("tileerror", onError);
            const marker = L.circleMarker([lat, lng], { radius: 9, color: "#b42318", weight: 3, fillColor: "#f04438", fillOpacity: 0.85 }).addTo(map);
            if (popup) { marker.bindPopup(popup); }
            maps[id] = map;
            setTimeout(function () { map.invalidateSize(); }, 150);
        },
        dispose: function (id) {
            if (maps[id]) { maps[id].remove(); delete maps[id]; }
        }
    };
})();

window.cyberguardDownload = function (fileName, base64) {
    const link = document.createElement("a");
    link.href = "data:text/csv;base64," + base64;
    link.download = fileName;
    document.body.appendChild(link);
    link.click();
    link.remove();
};
