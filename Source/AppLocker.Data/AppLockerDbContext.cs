using AppLocker.Data.Authentication;
using AppLocker.Data.Items;
using Microsoft.EntityFrameworkCore;

namespace AppLocker.Data;

public class AppLockerDbContext(DbContextOptions<AppLockerDbContext> options) : DbContext(options)
{
    public DbSet<UserCredential> Credentials => Set<UserCredential>();

    public DbSet<ProtectedItemRow> ProtectedItems => Set<ProtectedItemRow>();

    public DbSet<UnlockedFileRow> UnlockedFiles => Set<UnlockedFileRow>();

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

        modelBuilder.Entity<ProtectedItemRow>(entity =>
        {
            entity.ToTable("ProtectedItems");
            entity.HasKey(i => i.Id);

            // Windows paths ignore upper and lower case, so the database must too.
            entity.Property(i => i.Path).IsRequired().UseCollation("NOCASE");
            entity.HasIndex(i => i.Path).IsUnique();
        });

        modelBuilder.Entity<UnlockedFileRow>(entity =>
        {
            entity.ToTable("UnlockedFiles");
            entity.HasKey(u => u.PlainPath);
            entity.Property(u => u.PlainPath).UseCollation("NOCASE");

            // An unlocked file must belong to a real item. Removing the item removes its records.
            entity.HasOne<ProtectedItemRow>()
                .WithMany()
                .HasForeignKey(u => u.ItemId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}