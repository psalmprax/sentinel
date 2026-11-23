#!/usr/bin/env python3
"""A synthetic sanctions list the size of OFAC's SDN list, for load testing screening.

The names are invented, but they follow the shape of real lists: many Arabic, Persian, Russian, Korean
and Latin American individuals sharing very common given names, family names and particles, plus companies
sharing words such as "Trading", "General" and "LLC". Common tokens are what make fuzzy screening
expensive, so they are over-represented on purpose.

    python loadtest/synthetic_sanctions.py --designations 15000 > /tmp/sdn_like.csv
    curl -H "X-Sentinel-Key: $KEY" -F "file=@/tmp/sdn_like.csv" $URL/v1/admin/sanctions/lists/CUSTOM

Output is the CUSTOM CSV format: ref,name,aliases,type,dob,countries,program.
"""
import argparse
import csv
import random
import sys

GIVEN = {
    "arabic": ["Muhammad", "Mohammed", "Ahmad", "Ali", "Hassan", "Hussein", "Abdullah", "Omar", "Yusuf", "Ibrahim",
               "Khalid", "Mahmoud", "Mustafa", "Abdul Rahman", "Abu Bakr", "Hamza", "Bilal", "Tariq", "Salim", "Nasser"],
    "persian": ["Reza", "Mehdi", "Hossein", "Ali Reza", "Mohsen", "Javad", "Saeed", "Hamid", "Majid", "Ebrahim"],
    "russian": ["Ivan", "Sergei", "Dmitri", "Alexei", "Vladimir", "Andrei", "Nikolai", "Yuri", "Oleg", "Viktor"],
    "korean": ["Kim", "Pak", "Ri", "Choe", "Jong", "Kang", "Han", "O"],
    "latin": ["Jose", "Juan", "Carlos", "Luis", "Miguel", "Jorge", "Rafael", "Pedro", "Hector", "Ramon"],
}
FAMILY = {
    "arabic": ["Al-Hassan", "Al-Masri", "Al-Rashid", "Haddad", "Khalil", "Mansour", "Saleh", "Al-Qurashi", "Abbas", "Nasrallah",
               "Al-Zubaidi", "Hamdan", "Darwish", "Al-Tamimi", "Qasim", "Al-Shami", "Barakat", "Suleiman", "Jaber", "Awad"],
    "persian": ["Rezaei", "Hosseini", "Mohammadi", "Ahmadi", "Karimi", "Moradi", "Jafari", "Rahimi", "Sadeghi", "Ghasemi"],
    "russian": ["Ivanov", "Petrov", "Sidorov", "Smirnov", "Kuznetsov", "Popov", "Volkov", "Sokolov", "Lebedev", "Kozlov"],
    "korean": ["Chol", "Song Il", "Yong Ho", "Myong", "Su Jin", "Kwang", "Hyok", "Chun"],
    "latin": ["Garcia", "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez", "Perez", "Sanchez", "Ramirez", "Torres"],
}
COUNTRIES = {"arabic": ["SY", "IQ", "LB", "YE", "AE"], "persian": ["IR"], "russian": ["RU", "BY"], "korean": ["KP"],
             "latin": ["VE", "MX", "CO"]}
COMPANY_WORDS = ["Trading", "General", "Petroleum", "Shipping", "Logistics", "Industrial", "Investment", "Holding",
                 "Energy", "Commercial", "International", "Technical", "Engineering", "Maritime", "Import Export"]
COMPANY_SUFFIX = ["LLC", "Ltd", "Company", "Co", "FZE", "JSC", "OOO", "SA de CV", "Group"]
PROGRAMS = ["SDGT", "IRAN", "RUSSIA-EO14024", "DPRK", "SYRIA", "VENEZUELA", "SDNTK"]


def person(rng):
    culture = rng.choices(list(GIVEN), weights=[45, 15, 20, 8, 12])[0]
    parts = [rng.choice(GIVEN[culture])]
    if rng.random() < 0.4:
        parts.append(rng.choice(GIVEN[culture]))          # a second given / father's name
    parts.append(rng.choice(FAMILY[culture]))
    name = " ".join(parts)
    aliases = []
    for _ in range(rng.choice([0, 0, 1, 2, 3])):
        alias = name.replace("Muhammad", rng.choice(["Mohamed", "Mohammad", "Muhamad"])).replace("Yusuf", "Youssef")
        aliases.append(alias if alias != name else f"{parts[0]} {rng.choice(FAMILY[culture])}")
    dob = f"{rng.randint(1950, 1995)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
    return name, aliases, "individual", dob, rng.choice(COUNTRIES[culture])


def company(rng):
    words = rng.sample(COMPANY_WORDS, rng.choice([1, 2]))
    culture = rng.choice(list(FAMILY))
    name = f"{rng.choice(FAMILY[culture])} {' '.join(words)} {rng.choice(COMPANY_SUFFIX)}"
    aliases = [f"{rng.choice(FAMILY[culture])} {words[0]} {rng.choice(COMPANY_SUFFIX)}"] if rng.random() < 0.3 else []
    return name, aliases, "entity", "", rng.choice(COUNTRIES[culture])


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--designations", type=int, default=15_000)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    out = csv.writer(sys.stdout)
    out.writerow(["ref", "name", "aliases", "type", "dob", "countries", "program"])
    for i in range(args.designations):
        name, aliases, kind, dob, country = (person if rng.random() < 0.7 else company)(rng)
        out.writerow([f"SYN-{i:06d}", name, ";".join(aliases), kind, dob, country, rng.choice(PROGRAMS)])


if __name__ == "__main__":
    main()
