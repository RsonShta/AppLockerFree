using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AppLocker.Data.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "UserCredentials",
                columns: table => new
                {
                    Id = table.Column<int>(type: "INTEGER", nullable: false),
                    Version = table.Column<int>(type: "INTEGER", nullable: false),
                    PasswordSalt = table.Column<byte[]>(type: "BLOB", nullable: false),
                    Argon2MemoryKiB = table.Column<int>(type: "INTEGER", nullable: false),
                    Argon2Iterations = table.Column<int>(type: "INTEGER", nullable: false),
                    Argon2Parallelism = table.Column<int>(type: "INTEGER", nullable: false),
                    PasswordWrappedKey = table.Column<byte[]>(type: "BLOB", nullable: false),
                    RecoveryWrappedKey = table.Column<byte[]>(type: "BLOB", nullable: false),
                    FailedAttempts = table.Column<int>(type: "INTEGER", nullable: false),
                    LockedUntil = table.Column<DateTimeOffset>(type: "TEXT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UserCredentials", x => x.Id);
                    table.CheckConstraint("CK_UserCredentials_SingleRow", "Id = 1");
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "UserCredentials");
        }
    }
}
