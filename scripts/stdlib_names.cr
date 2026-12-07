require "../src/ameba-security/flow/def_names"

USAGE = "usage: crystal run scripts/stdlib_names.cr -- <standard library src folder>"

folder = ARGV.first? || abort USAGE
puts Ameba::Security::Flow::DefNames.in_folder(folder).join('\n')
