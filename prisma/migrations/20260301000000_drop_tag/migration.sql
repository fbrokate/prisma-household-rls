-- THE DROP CASE: the policies migration created a policy on "Tag" and stays exactly as it
-- was applied. The table, its policy and its privileges go together, here.

-- DropForeignKey
ALTER TABLE "Tag" DROP CONSTRAINT "Tag_householdId_fkey";

-- DropTable
DROP TABLE "Tag";
