require('dotenv').config();
const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs');

const prisma = new PrismaClient();

(async () => {
  const email = "admin@test.com";   // <-- pas eventueel aan
  const password = "1234";          // <-- kies wachtwoord
  const name = "Super Admin";       // <-- naam die je wilt

  const hash = await bcrypt.hash(password, 10);

  const user = await prisma.user.create({
    data: {
      email,
      password: hash,
      name,
      role: 'ADMIN',
      adminProfile: { create: { permissions: ['*'] } }
    }
  });

  console.log("✅ Admin aangemaakt:", user.email);
  await prisma.$disconnect();
})();

