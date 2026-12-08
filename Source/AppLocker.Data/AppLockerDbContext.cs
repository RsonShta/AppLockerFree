using AppLocker.Data.Authentication;
using Microsoft.EntityFrameworkCore;

namespace AppLocker.Data;

public class AppLockerDbContext(DbContextOptions<AppLockerDbContext> options) : DbContext(options)
{
    public DbSet<UserCredential> Credentials => Set<UserCredential>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<UserCredential>(entity =>
        {
            // The database itself refuses a second row.
            entity.ToTable("UserCredentials", table =>
                table.HasCheckConstraint("CK_UserCredentials_SingleRow", "Id = 1"));

            entity.HasKey(c => c.Id);
            entity.Property(c => c.Id).ValueGeneratedNever();
            entity.Property(c => c.PasswordSalt).IsRequired();
            entity.Property(c => c.PasswordWrappedKey).IsRequired();
            entity.Property(c => c.RecoveryWrappedKey).IsRequired();
        });
    }
}