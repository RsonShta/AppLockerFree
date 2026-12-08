using AppLocker.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace AppLocker.Service;

// Used only by the "dotnet ef" tool to create migrations. It never touches your real database.
internal sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<AppLockerDbContext>
{
    public AppLockerDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<AppLockerDbContext>()
            .UseSqlite("Data Source=design-time-only.db")
            .Options;

        return new AppLockerDbContext(options);
    }
}