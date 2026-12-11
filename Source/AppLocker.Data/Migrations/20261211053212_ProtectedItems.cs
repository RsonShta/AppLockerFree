using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AppLocker.Data.Migrations
{
    /// <inheritdoc />
    public partial class ProtectedItems : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ProtectedItems",
                columns: table => new
                {
                    Id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    Path = table.Column<string>(type: "TEXT", nullable: false, collation: "NOCASE"),
                    IsFolder = table.Column<bool>(type: "INTEGER", nullable: false),
                    AddedUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ProtectedItems", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "UnlockedFiles",
                columns: table => new
                {
                    PlainPath = table.Column<string>(type: "TEXT", nullable: false, collation: "NOCASE"),
                    ItemId = table.Column<int>(type: "INTEGER", nullable: false),
                    UnlockedUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UnlockedFiles", x => x.PlainPath);
                    table.ForeignKey(
                        name: "FK_UnlockedFiles_ProtectedItems_ItemId",
                        column: x => x.ItemId,
                        principalTable: "ProtectedItems",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ProtectedItems_Path",
                table: "ProtectedItems",
                column: "Path",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_UnlockedFiles_ItemId",
                table: "UnlockedFiles",
                column: "ItemId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "UnlockedFiles");

            migrationBuilder.DropTable(
                name: "ProtectedItems");
        }
    }
}
