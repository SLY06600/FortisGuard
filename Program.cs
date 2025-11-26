using System.Security.Cryptography;
using System.Text.Json;
using System.Linq;
using System.Collections.Generic;

string folderToScan = @"C:\Users\Baraduc\Downloads";

string signatureFile = "signatures.json";

List<string> knownHashes = new List<string>();

// Load .env into process environment variables (if present)
void LoadDotEnv(string path)
{
    try
    {
        if (!File.Exists(path)) return;
        foreach (var raw in File.ReadAllLines(path))
        {
            var line = raw.Trim();
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (line.StartsWith("#")) continue;
            var idx = line.IndexOf('=');
            if (idx <= 0) continue;
            var name = line.Substring(0, idx).Trim();
            var value = line.Substring(idx + 1).Trim();
            if ((value.StartsWith("\"") && value.EndsWith("\"")) || (value.StartsWith("'") && value.EndsWith("'")))
            {
                value = value.Substring(1, value.Length - 2);
            }
            Environment.SetEnvironmentVariable(name, value, EnvironmentVariableTarget.Process);
        }
    }
    catch
    {
        // ignore any error reading .env; we'll fall back to existing behavior
    }
}

LoadDotEnv(".env");

// Try to read signatures from file first (if present)
if (File.Exists(signatureFile))
{
    try
    {
        string json = File.ReadAllText(signatureFile);
        var signatureData = JsonSerializer.Deserialize<Dictionary<string, List<string>>>(json);
        if (signatureData != null && signatureData.ContainsKey("signatures"))
        {
            knownHashes = signatureData["signatures"] ?? new List<string>();
        }
    }
    catch
    {
        // ignore parse errors and fall back to env vars below
    }
}

// If file not present or contains no signatures, try environment variables
if (knownHashes.Count == 0)
{
    // First try a combined comma-separated variable
    var envList = Environment.GetEnvironmentVariable("SIGNATURES_LIST");
    if (!string.IsNullOrWhiteSpace(envList))
    {
        knownHashes = envList
            .Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim())
            .Where(s => !string.IsNullOrEmpty(s))
            .ToList();
    }

    // Otherwise try individual variables SIGNATURE_1..SIGNATURE_10
    if (knownHashes.Count == 0)
    {
        for (int i = 1; i <= 10; i++)
        {
            var v = Environment.GetEnvironmentVariable($"SIGNATURE_{i}");
            if (!string.IsNullOrWhiteSpace(v)) knownHashes.Add(v.Trim());
        }
    }
}

if (knownHashes.Count == 0)
{
    Console.WriteLine("❌ Aucune signature trouvée (ni dans signatures.json, ni dans les variables d'environnement).");
    return;
}

Console.WriteLine("🔍 Début du scan...");

foreach (var file in Directory.GetFiles(folderToScan, "*.*", SearchOption.AllDirectories))
{
    try
    {
        using var md5 = MD5.Create();
        using var stream = File.OpenRead(file);
        var hash = BitConverter.ToString(md5.ComputeHash(stream)).Replace("-", "").ToLower();

        if (knownHashes.Contains(hash))
            Console.WriteLine($"⚠️ [INFECTÉ] {file}");
        else
            Console.WriteLine($"✅ [Sain] {file}");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"⚠️ Erreur sur {file} : {ex.Message}");
    }
}

Console.WriteLine("✅ Scan terminé.");
