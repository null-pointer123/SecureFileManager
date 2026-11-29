using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using Microsoft.Data.Sqlite;

namespace SecureFileManager;

internal static class Program
{
    private static async Task Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        var app = new FileManagerApp();
        await app.InitializeAsync();

        Console.WriteLine("=== SecureFileManager ===");
        Console.WriteLine("Защищённый файловый менеджер | .NET 8 | SQLite");

        while (true)
        {
            Console.WriteLine("\n1. Регистрация  2. Вход  0. Выход");
            try
            {
                switch (Read("Выбор"))
                {
                    case "1": await app.RegisterAsync(); break;
                    case "2":
                        var user = await app.LoginAsync();
                        if (user is not null) await RunUserMenu(app, user);
                        break;
                    case "0": return;
                    default: Console.WriteLine("Неизвестная команда."); break;
                }
            }
            catch (SqliteException ex) when (ex.SqliteErrorCode == 5 || ex.SqliteErrorCode == 6)
            {
                Console.WriteLine("База данных временно занята. Повторите операцию через несколько секунд.");
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or IOException)
            {
                Console.WriteLine($"Операция не выполнена: {ex.Message}");
            }
        }
    }

    private static async Task RunUserMenu(FileManagerApp app, User user)
    {
        while (true)
        {
            Console.WriteLine($"\nПользователь: {user.Username}");
            Console.WriteLine("""
            1. Список дисков
            2. Список файлов в рабочей папке
            3. Создать/записать текстовый файл
            4. Прочитать файл
            5. Удалить файл
            6. Сохранить объект в JSON
            7. Прочитать JSON
            8. Сохранить объект в XML
            9. Прочитать XML
            10. Создать ZIP-архив рабочей папки
            11. Распаковать ZIP в рабочую папку
            12. Показать журнал аудита
            0. Выйти из аккаунта
            """);
            var choice = Read("Выбор");
            try
            {
                switch (choice)
                {
                    case "1": app.ShowDrives(); break;
                    case "2": app.ListFiles(user); break;
                    case "3": await app.WriteTextAsync(user, Read("Имя файла"), Read("Текст")); break;
                    case "4": app.ReadText(user, Read("Имя файла")); break;
                    case "5": await app.DeleteFileAsync(user, Read("Имя файла")); break;
                    case "6": await app.WriteJsonAsync(user, Read("Имя файла JSON"), Read("Название записи")); break;
                    case "7": app.ReadJson(user, Read("Имя файла JSON")); break;
                    case "8": await app.WriteXmlAsync(user, Read("Имя файла XML"), Read("Название записи")); break;
                    case "9": app.ReadXml(user, Read("Имя файла XML")); break;
                    case "10": await app.CreateZipAsync(user, Read("Имя ZIP-архива")); break;
                    case "11": await app.ExtractZipAsync(user, Read("Имя ZIP-архива")); break;
                    case "12": await app.ShowAuditAsync(user); break;
                    case "0": return;
                    default: Console.WriteLine("Неизвестная команда."); break;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Операция отклонена: {ex.Message}");
                await app.AuditAsync(user.Id, "error", null, ex.GetType().Name);
            }
        }
    }

    private static string Read(string label)
    {
        Console.Write($"{label}: ");
        return Console.ReadLine()?.Trim() ?? "";
    }
}

internal sealed class FileManagerApp
{
    private readonly string _dataDir = Path.Combine(AppContext.BaseDirectory, "data");
    private readonly string _root;
    private readonly string _dbPath;
    private const long MaxFileBytes = 10 * 1024 * 1024;
    private const long MaxExtractedBytes = 50 * 1024 * 1024;
    private const int MaxZipEntries = 500;

    public FileManagerApp()
    {
        _root = Path.GetFullPath(Path.Combine(_dataDir, "files"));
        _dbPath = Path.Combine(_dataDir, "securefiles.db");
    }

    private SqliteConnection OpenConnection()
    {
        var connection = new SqliteConnection($"Data Source={_dbPath};Default Timeout=5;");
        connection.Open();
        using var pragma = connection.CreateCommand();
        pragma.CommandText = "PRAGMA foreign_keys = ON;";
        pragma.ExecuteNonQuery();
        return connection;
    }

    public Task InitializeAsync()
    {
        Directory.CreateDirectory(_root);
        using var connection = OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA journal_mode=WAL;";
        command.ExecuteNonQuery();
        command.CommandText = """
        CREATE TABLE IF NOT EXISTS Users(
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            Username TEXT NOT NULL UNIQUE,
            PasswordHash TEXT NOT NULL,
            PasswordSalt TEXT NOT NULL,
            CreatedAt TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS Files(
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            FileName TEXT NOT NULL,
            CreatedAt TEXT NOT NULL,
            Size INTEGER NOT NULL,
            Location TEXT NOT NULL,
            OwnerId INTEGER NOT NULL REFERENCES Users(Id),
            UNIQUE(Location, OwnerId)
        );
        CREATE TABLE IF NOT EXISTS Operations(
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            Timestamp TEXT NOT NULL,
            OperationType TEXT NOT NULL,
            FileId INTEGER NULL REFERENCES Files(Id) ON DELETE SET NULL,
            UserId INTEGER NOT NULL REFERENCES Users(Id),
            Details TEXT NULL
        );
        """;
        command.ExecuteNonQuery();
        return Task.CompletedTask;
    }

    public async Task RegisterAsync()
    {
        var username = ReadInput("Логин");
        var password = ReadPassword("Пароль");
        if (username.Length is < 3 or > 50 || username.Any(char.IsControl))
            throw new InvalidOperationException("Логин должен содержать от 3 до 50 символов.");
        if (password.Length < 10)
            throw new InvalidOperationException("Пароль должен содержать минимум 10 символов.");

        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = HashPassword(password, salt);
        using var c = OpenConnection();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT INTO Users(Username,PasswordHash,PasswordSalt,CreatedAt) VALUES($u,$h,$s,$d);";
        cmd.Parameters.AddWithValue("$u", username);
        cmd.Parameters.AddWithValue("$h", Convert.ToBase64String(hash));
        cmd.Parameters.AddWithValue("$s", Convert.ToBase64String(salt));
        cmd.Parameters.AddWithValue("$d", DateTime.UtcNow.ToString("O"));
        try
        {
            await cmd.ExecuteNonQueryAsync();
            Console.WriteLine("Регистрация выполнена.");
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 19)
        {
            throw new InvalidOperationException("Такой логин уже зарегистрирован. Выберите другой.");
        }
    }

    public async Task<User?> LoginAsync()
    {
        var username = ReadInput("Логин");
        var password = ReadPassword("Пароль");
        User? user = null;
        byte[]? expected = null;
        byte[]? salt = null;

        // Сначала полностью считываем данные и закрываем reader/connection.
        // Только после этого записываем событие в журнал аудита.
        using (var c = OpenConnection())
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT Id,Username,PasswordHash,PasswordSalt FROM Users WHERE Username=$u;";
            cmd.Parameters.AddWithValue("$u", username);
            using (var reader = await cmd.ExecuteReaderAsync())
            {
                if (await reader.ReadAsync())
                {
                    user = new User(reader.GetInt64(0), reader.GetString(1));
                    expected = Convert.FromBase64String(reader.GetString(2));
                    salt = Convert.FromBase64String(reader.GetString(3));
                }
            }
        }

        if (user is null || expected is null || salt is null)
        {
            // Нельзя записать неизвестный логин в Operations: UserId связан внешним ключом с Users.
            Console.WriteLine("Неверный логин или пароль.");
            return null;
        }

        var actual = HashPassword(password, salt);
        if (!CryptographicOperations.FixedTimeEquals(expected, actual))
        {
            await AuditAsync(user.Id, "login_failed", null, "Неудачная попытка авторизации");
            Console.WriteLine("Неверный логин или пароль.");
            return null;
        }

        await AuditAsync(user.Id, "login", null, "Успешная авторизация");
        Console.WriteLine("Вход выполнен успешно.");
        return user;
    }

    private static byte[] HashPassword(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 310_000, HashAlgorithmName.SHA256, 32);

    public void ShowDrives()
    {
        foreach (var drive in DriveInfo.GetDrives())
        {
            Console.WriteLine($"\n{drive.Name} | Тип: {drive.DriveType} | Готов: {drive.IsReady}");
            if (drive.IsReady)
                Console.WriteLine($"ФС: {drive.DriveFormat}; Всего: {drive.TotalSize:N0} байт; " +
                                  $"Свободно: {drive.AvailableFreeSpace:N0} байт; Метка: {drive.VolumeLabel}");
        }
    }

    public void ListFiles(User user)
    {
        var directory = UserDirectory(user);
        foreach (var path in Directory.EnumerateFiles(directory))
        {
            var info = new FileInfo(path);
            Console.WriteLine($"{info.Name,-35} {info.Length,12:N0} байт  {info.LastWriteTime}");
        }
    }

    public async Task WriteTextAsync(User user, string name, string content)
    {
        var path = SafePath(user, name);
        if (Encoding.UTF8.GetByteCount(content) > MaxFileBytes)
            throw new InvalidOperationException("Превышен лимит файла 10 МБ.");
        await File.WriteAllTextAsync(path, content, new UTF8Encoding(false));
        await SaveFileRecordAsync(user, path, "create_or_modify");
        Console.WriteLine("Файл сохранён.");
    }

    public void ReadText(User user, string name)
    {
        var path = SafePath(user, name);
        if (!File.Exists(path)) throw new FileNotFoundException("Файл не найден.");
        var info = new FileInfo(path);
        if (info.Length > MaxFileBytes) throw new InvalidOperationException("Файл превышает лимит чтения.");
        Console.WriteLine(File.ReadAllText(path, Encoding.UTF8));
    }

    public async Task DeleteFileAsync(User user, string name)
    {
        var path = SafePath(user, name);
        if (!File.Exists(path)) throw new FileNotFoundException("Файл не найден.");
        File.Delete(path);
        await RemoveFileRecordAsync(user, path);
        Console.WriteLine("Файл удалён.");
    }

    public async Task WriteJsonAsync(User user, string name, string title)
    {
        var path = SafePath(user, EnsureExtension(name, ".json"));
        var payload = new NoteDocument(title, DateTime.UtcNow, "Демонстрационная запись");
        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
        await File.WriteAllTextAsync(path, json, Encoding.UTF8);
        await SaveFileRecordAsync(user, path, "json_write");
        Console.WriteLine("JSON сохранён.");
    }

    public void ReadJson(User user, string name)
    {
        var path = SafePath(user, EnsureExtension(name, ".json"));
        var info = new FileInfo(path);
        if (!info.Exists || info.Length > MaxFileBytes) throw new InvalidOperationException("JSON-файл отсутствует или слишком велик.");
        var options = new JsonSerializerOptions { MaxDepth = 16, PropertyNameCaseInsensitive = false };
        var item = JsonSerializer.Deserialize<NoteDocument>(File.ReadAllText(path, Encoding.UTF8), options)
                   ?? throw new InvalidDataException("Пустой JSON.");
        Console.WriteLine($"Название: {item.Title}\nСоздан: {item.CreatedUtc:O}\nСодержимое: {item.Content}");
    }

    public async Task WriteXmlAsync(User user, string name, string title)
    {
        var path = SafePath(user, EnsureExtension(name, ".xml"));
        var settings = new XmlWriterSettings { Indent = true, Encoding = new UTF8Encoding(false) };
        using (var writer = XmlWriter.Create(path, settings))
        {
            writer.WriteStartDocument();
            writer.WriteStartElement("Note");
            writer.WriteElementString("Title", title);
            writer.WriteElementString("CreatedUtc", DateTime.UtcNow.ToString("O"));
            writer.WriteElementString("Content", "Демонстрационная запись");
            writer.WriteEndElement();
            writer.WriteEndDocument();
        }
        await SaveFileRecordAsync(user, path, "xml_write");
        Console.WriteLine("XML сохранён.");
    }

    public void ReadXml(User user, string name)
    {
        var path = SafePath(user, EnsureExtension(name, ".xml"));
        var info = new FileInfo(path);
        if (!info.Exists || info.Length > MaxFileBytes) throw new InvalidOperationException("XML-файл отсутствует или слишком велик.");
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaxFileBytes,
            MaxCharactersFromEntities = 1024
        };
        using var reader = XmlReader.Create(path, settings);
        var doc = new System.Xml.Linq.XDocument();
        doc = System.Xml.Linq.XDocument.Load(reader);
        Console.WriteLine(doc);
    }

    public async Task CreateZipAsync(User user, string archiveName)
    {
        var zipPath = SafePath(user, EnsureExtension(archiveName, ".zip"));
        var directory = UserDirectory(user);
        using (var archive = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            foreach (var file in Directory.EnumerateFiles(directory))
            {
                if (Path.GetFullPath(file).Equals(Path.GetFullPath(zipPath), StringComparison.OrdinalIgnoreCase)) continue;
                var info = new FileInfo(file);
                if (info.Length > MaxFileBytes) continue;
                archive.CreateEntryFromFile(file, info.Name, CompressionLevel.Optimal);
            }
        }
        await SaveFileRecordAsync(user, zipPath, "zip_create");
        Console.WriteLine("Архив создан.");
    }

    public async Task ExtractZipAsync(User user, string archiveName)
    {
        var zipPath = SafePath(user, EnsureExtension(archiveName, ".zip"));
        if (!File.Exists(zipPath)) throw new FileNotFoundException("Архив не найден.");

        var destination = UserDirectory(user);
        var staging = Path.Combine(destination, ".extract-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(staging);
        try
        {
            using var archive = ZipFile.OpenRead(zipPath);
            if (archive.Entries.Count > MaxZipEntries)
                throw new InvalidOperationException("В архиве слишком много элементов.");

            long declaredTotal = 0;
            long actualTotal = 0;
            var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in archive.Entries)
            {
                declaredTotal = checked(declaredTotal + entry.Length);
                if (declaredTotal > MaxExtractedBytes)
                    throw new InvalidOperationException("Превышен лимит распакованных данных 50 МБ.");
                if (entry.Length > 0 && entry.CompressedLength == 0)
                    throw new InvalidDataException("Некорректный элемент архива.");

                var relativeName = entry.FullName.Replace('\\', Path.DirectorySeparatorChar)
                                                 .Replace('/', Path.DirectorySeparatorChar);
                if (Path.IsPathRooted(relativeName))
                    throw new InvalidDataException("В архиве обнаружен абсолютный путь.");
                var target = Path.GetFullPath(Path.Combine(staging, relativeName));
                EnsureInsideRoot(staging, target);
                if (!targets.Add(target))
                    throw new InvalidDataException("В архиве есть повторяющиеся имена файлов.");

                if (entry.FullName.EndsWith('/') || entry.FullName.EndsWith('\\'))
                {
                    Directory.CreateDirectory(target);
                    continue;
                }

                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                await using var input = entry.Open();
                await using var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                var buffer = new byte[81920];
                int read;
                while ((read = await input.ReadAsync(buffer)) > 0)
                {
                    actualTotal = checked(actualTotal + read);
                    if (actualTotal > MaxExtractedBytes)
                        throw new InvalidOperationException("Превышен лимит фактически распакованных данных 50 МБ.");
                    await output.WriteAsync(buffer.AsMemory(0, read));
                }
            }

            // Не перезаписываем существующие файлы. Если конфликт есть, операция отменяется.
            foreach (var file in Directory.EnumerateFiles(staging, "*", SearchOption.AllDirectories))
            {
                var relative = Path.GetRelativePath(staging, file);
                var target = Path.GetFullPath(Path.Combine(destination, relative));
                EnsureInsideRoot(destination, target);
                if (File.Exists(target) || Directory.Exists(target))
                    throw new IOException($"Файл или папка уже существует: {relative}");
            }
            foreach (var dir in Directory.EnumerateDirectories(staging, "*", SearchOption.AllDirectories)
                                           .OrderBy(d => d.Length))
            {
                var relative = Path.GetRelativePath(staging, dir);
                var target = Path.GetFullPath(Path.Combine(destination, relative));
                if (Directory.Exists(target) || File.Exists(target))
                    throw new IOException($"Файл или папка уже существует: {relative}");
            }

            foreach (var dir in Directory.EnumerateDirectories(staging, "*", SearchOption.AllDirectories)
                                          .OrderBy(d => d.Length))
            {
                var target = Path.Combine(destination, Path.GetRelativePath(staging, dir));
                Directory.CreateDirectory(target);
            }
            foreach (var file in Directory.EnumerateFiles(staging, "*", SearchOption.AllDirectories))
            {
                var target = Path.Combine(destination, Path.GetRelativePath(staging, file));
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Move(file, target);
            }

            await AuditAsync(user.Id, "zip_extract", null, $"Извлечён архив {Path.GetFileName(zipPath)}");
            Console.WriteLine("Архив распакован.");
        }
        finally
        {
            try { if (Directory.Exists(staging)) Directory.Delete(staging, recursive: true); }
            catch (IOException) { /* Временные файлы можно удалить вручную, если они заняты ОС. */ }
            catch (UnauthorizedAccessException) { }
        }
    }

    public async Task ShowAuditAsync(User user)
    {
        using var c = OpenConnection();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT Timestamp,OperationType,Details
            FROM Operations WHERE UserId=$u ORDER BY Id DESC LIMIT 100;
            """;
        cmd.Parameters.AddWithValue("$u", user.Id);
        using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
            Console.WriteLine(
    $"{reader.GetString(0)} | {reader.GetString(1)} | {(reader.IsDBNull(2) ? "" : reader.GetString(2))}");
    }

    public async Task AuditAsync(long userId, string type, long? fileId, string? details)
    {
        using var c = OpenConnection();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT INTO Operations(Timestamp,OperationType,FileId,UserId,Details) VALUES($t,$o,$f,$u,$d);";
        cmd.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("O"));
        cmd.Parameters.AddWithValue("$o", type);
        cmd.Parameters.AddWithValue("$f", (object?)fileId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$u", userId);
        cmd.Parameters.AddWithValue("$d", (object?)details ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync();
    }

    private async Task SaveFileRecordAsync(User user, string path, string operation)
    {
        var info = new FileInfo(path);
        using var c = OpenConnection();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO Files(FileName,CreatedAt,Size,Location,OwnerId)
            VALUES($n,$d,$s,$l,$u)
            ON CONFLICT(Location,OwnerId) DO UPDATE SET FileName=excluded.FileName,Size=excluded.Size;
            """;
        cmd.Parameters.AddWithValue("$n", info.Name);
        cmd.Parameters.AddWithValue("$d", info.CreationTimeUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$s", info.Length);
        cmd.Parameters.AddWithValue("$l", path);
        cmd.Parameters.AddWithValue("$u", user.Id);
        await cmd.ExecuteNonQueryAsync();
        using var idCommand = c.CreateCommand();
        idCommand.CommandText = "SELECT Id FROM Files WHERE Location=$l AND OwnerId=$u;";
        idCommand.Parameters.AddWithValue("$l", path);
        idCommand.Parameters.AddWithValue("$u", user.Id);
        var fileId = (long)(await idCommand.ExecuteScalarAsync() ?? 0L);
        await AuditAsync(user.Id, operation, fileId == 0 ? null : fileId, $"{info.Name}; размер={info.Length}");
    }

    private async Task RemoveFileRecordAsync(User user, string path)
    {
        using var c = OpenConnection();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM Files WHERE Location=$p AND OwnerId=$u;";
        cmd.Parameters.AddWithValue("$p", path);
        cmd.Parameters.AddWithValue("$u", user.Id);
        await cmd.ExecuteNonQueryAsync();
        await AuditAsync(user.Id, "delete", null, Path.GetFileName(path));
    }

    private string UserDirectory(User user)
    {
        var dir = Path.Combine(_root, user.Id.ToString());
        Directory.CreateDirectory(dir);
        return dir;
    }

    private string SafePath(User user, string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName) || Path.IsPathRooted(fileName))
            throw new InvalidOperationException("Укажите только имя файла, без абсолютного пути.");
        if (fileName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
            fileName.Contains('/') || fileName.Contains('\\') ||
            fileName is "." or ".." || fileName.Contains("..", StringComparison.Ordinal))
            throw new InvalidOperationException("Недопустимое имя файла или попытка Path Traversal.");
        var root = Path.GetFullPath(UserDirectory(user)) + Path.DirectorySeparatorChar;
        var full = Path.GetFullPath(Path.Combine(root, fileName));
        EnsureInsideRoot(root, full);
        return full;
    }

    private static void EnsureInsideRoot(string root, string target)
    {
        var normalizedRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var normalizedTarget = Path.GetFullPath(target);
        if (!normalizedTarget.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Путь выходит за пределы рабочей папки.");
    }

    private static string EnsureExtension(string name, string extension) =>
        Path.HasExtension(name) ? name : name + extension;

    private static string ReadInput(string label)
    {
        Console.Write($"{label}: ");
        return Console.ReadLine()?.Trim() ?? "";
    }

    private static string ReadPassword(string label)
    {
        Console.Write($"{label}: ");
        var value = new StringBuilder();
        ConsoleKeyInfo key;
        while ((key = Console.ReadKey(true)).Key != ConsoleKey.Enter)
        {
            if (key.Key == ConsoleKey.Backspace && value.Length > 0) value.Length--;
            else if (!char.IsControl(key.KeyChar)) value.Append(key.KeyChar);
        }
        Console.WriteLine();
        return value.ToString();
    }
}

internal sealed record User(long Id, string Username);
internal sealed record NoteDocument(string Title, DateTime CreatedUtc, string Content);
