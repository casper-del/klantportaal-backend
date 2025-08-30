const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs');

const prisma = new PrismaClient();

async function main() {
  // ✏️ Vul hieronder je klantgegevens in:
  const email = "victor@isoguard.nl";    // klant login email
  const password = "Welkom123";        // klant wachtwoord
  const name = "Victor";           // naam contactpersoon
  const company = "Isoguard B.V.";         // bedrijfsnaam

  const hash = await bcrypt.hash(password, 10);

  const user = await prisma.user.create({
    data: {
      email,
      password: hash,
      name,
      role: "CLIENT",
      clientProfile: {
        create: {
          name: company,
          contactName: name
        }
      }
    }
  });

  console.log("✅ Client created:", user);
  console.log("👉 Inloggen met email:", email, "wachtwoord:", password);
}

main()
  .catch(e => console.error(e))
  .finally(() => prisma.$disconnect());
