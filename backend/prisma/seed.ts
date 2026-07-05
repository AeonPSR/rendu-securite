import { PrismaClient } from "@prisma/client";
import { hashPassword } from "../src/lib/auth";

const prisma = new PrismaClient();

async function main() {
  // Clear existing data
  await prisma.expense.deleteMany();
  await prisma.user.deleteMany();

  // Fix VULN-04: mots de passe hachés (scrypt + sel) au lieu du clair.
  const alice = await prisma.user.create({
    data: {
      email: "alice@corp.local",
      password: hashPassword("password123"),
      name: "Alice Martin",
      role: "employee",
      department: "Ingénierie",
      phone: "06 12 34 56 78",
    },
  });

  const bob = await prisma.user.create({
    data: {
      email: "bob@corp.local",
      password: hashPassword("password123"),
      name: "Bob Dupont",
      role: "employee",
      department: "Marketing",
    },
  });

  const admin = await prisma.user.create({
    data: {
      email: "admin@corp.local",
      password: hashPassword("admin123"),
      name: "Admin Finance",
      role: "admin",
      department: "Finance",
    },
  });

  await prisma.expense.createMany({
    data: [
      {
        title: "Déplacement Paris-Lyon",
        amount: 89.5,
        category: "transport",
        description: "TGV aller-retour pour réunion client Acme Corp",
        status: "pending",
        userId: alice.id,
      },
      {
        title: "Repas client",
        amount: 45.0,
        category: "repas",
        description: "Déjeuner avec le client Acme Corp — restaurant Le Bistrot",
        status: "approved",
        userId: alice.id,
      },
      {
        title: "Hôtel conférence DevDays",
        amount: 120.0,
        category: "hébergement",
        description: "Nuit d'hôtel pour conférence tech à Paris, 14 nov.",
        status: "pending",
        userId: bob.id,
      },
      {
        title: "Fournitures bureau",
        amount: 32.5,
        category: "matériel",
        description: "Achat de stylos et cahiers pour l'équipe",
        status: "rejected",
        userId: bob.id,
      },
    ],
  });

  console.log("✓ Seed terminé");
  console.log("  alice@corp.local   / password123  (employee)");
  console.log("  bob@corp.local     / password123  (employee)");
  console.log("  admin@corp.local   / admin123     (admin)");
}

main()
  .catch(console.error)
  .finally(() => prisma.$disconnect());
