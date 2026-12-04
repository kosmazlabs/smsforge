import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

import { useLocale } from "../../i18n";
import {
  Phase2ApiClient,
  type Contact,
  type NamedRecord,
} from "../onboarding/api-client";
import {
  Phase2PageAccess,
  mutationAvailable,
  safeAPIErrorCode,
} from "../onboarding/Phase2PageAccess";

type LoadState = "loading" | "ready" | "error";
type MembershipAction = "add" | "remove";

interface LocalizedMessage {
  readonly en: string;
  readonly tr: string;
}

interface PendingMembershipMutation {
  readonly fingerprint: string;
  readonly idempotencyKey: string;
}

interface PendingContactTagMutation {
  readonly fingerprint: string;
  readonly idempotencyKey: string;
}

export function ListsPage() {
  const { l } = useLocale();
  return (
    <>
      <p className="eyebrow">{l("Contact organization", "Kişi organizasyonu")}</p>
      <h1>{l("Lists & tags", "Listeler ve etiketler")}</h1>
      <p className="page-description">
        {l(
          "Organize campaign audiences with lists and color-coded tags. Membership relationships are enforced on the backend with same-tenant composite foreign keys.",
          "Kampanya hedeflerini listeler ve renkli etiketlerle düzenleyin. Üyelik ilişkileri backend'de aynı firma composite foreign key'iyle doğrulanır.",
        )}
      </p>
      <Phase2PageAccess permission="contacts.read">
        {(client) => <ListsWorkspace client={client} />}
      </Phase2PageAccess>
    </>
  );
}

function ListsWorkspace({ client }: { readonly client: Phase2ApiClient }) {
  const { l } = useLocale();
  const [lists, setLists] = useState<readonly NamedRecord[]>([]);
  const [tags, setTags] = useState<readonly NamedRecord[]>([]);
  const [contacts, setContacts] = useState<readonly Contact[]>([]);
  const [state, setState] = useState<LoadState>("loading");
  const [message, setMessage] = useState<LocalizedMessage | null>(null);
  const [listName, setListName] = useState("");
  const [description, setDescription] = useState("");
  const [tagName, setTagName] = useState("");
  const [color, setColor] = useState("#175bcc");
  const [membershipListId, setMembershipListId] = useState("");
  const [membershipContactId, setMembershipContactId] = useState("");
  const [membershipBusy, setMembershipBusy] = useState<MembershipAction | null>(null);
  const [membershipNotice, setMembershipNotice] =
    useState<LocalizedMessage | null>(null);
  const [membershipError, setMembershipError] = useState("");
  const [tagContactId, setTagContactId] = useState("");
  const [tagId, setTagId] = useState("");
  const [tagBusy, setTagBusy] = useState(false);
  const [tagNotice, setTagNotice] = useState<LocalizedMessage | null>(null);
  const [tagError, setTagError] = useState("");
  const canManage = mutationAvailable(client, "contacts.manage");
  const messageText = message === null ? "" : l(message.en, message.tr);
  const membershipNoticeText =
    membershipNotice === null ? "" : l(membershipNotice.en, membershipNotice.tr);
  const tagNoticeText = tagNotice === null ? "" : l(tagNotice.en, tagNotice.tr);
  const mounted = useRef(true);
  const readController = useRef<AbortController | undefined>(undefined);
  const readGeneration = useRef(0);
  const membershipController = useRef<AbortController | undefined>(undefined);
  const membershipGeneration = useRef(0);
  const membershipLocked = useRef(false);
  const pendingMembership = useRef<PendingMembershipMutation | undefined>(undefined);
  const tagController = useRef<AbortController | undefined>(undefined);
  const tagGeneration = useRef(0);
  const tagLocked = useRef(false);
  const pendingContactTag = useRef<PendingContactTagMutation | undefined>(undefined);
  const selectedTagContact = useRef("");
  const selectedTag = useRef("");

  const load = useCallback(() => {
    readController.current?.abort();
    const controller = new AbortController();
    const generation = readGeneration.current + 1;
    readGeneration.current = generation;
    readController.current = controller;
    setState("loading");
    return Promise.all([
      client.listContactLists(controller.signal),
      client.listTags(controller.signal),
      client.listContacts(controller.signal),
    ]).then(([listPage, tagPage, contactPage]) => {
      if (!mounted.current || controller.signal.aborted || generation !== readGeneration.current) {
        return;
      }
      setLists(listPage.items);
      setTags(tagPage.items);
      setContacts(contactPage.items);
      setMembershipListId((current) =>
        listPage.items.some((item) => item.id === current) ? current : "");
      setMembershipContactId((current) =>
        contactPage.items.some((item) => item.id === current) ? current : "");
      const nextTagContact = contactPage.items.some(
        (item) => item.id === selectedTagContact.current,
      ) ? selectedTagContact.current : "";
      const nextTag = tagPage.items.some(
        (item) => item.id === selectedTag.current,
      ) ? selectedTag.current : "";
      selectedTagContact.current = nextTagContact;
      selectedTag.current = nextTag;
      setTagContactId(nextTagContact);
      setTagId(nextTag);
      setState("ready");
    }).catch((error: unknown) => {
      if (
        mounted.current &&
        !controller.signal.aborted &&
        generation === readGeneration.current
      ) {
        const code = safeAPIErrorCode(error);
        setMessage({ en: code, tr: code });
        setState("error");
      }
    }).finally(() => {
      if (generation === readGeneration.current && readController.current === controller) {
        readController.current = undefined;
      }
    });
  }, [client]);

  useEffect(() => {
    mounted.current = true;
    void load();
    return () => {
      mounted.current = false;
      readGeneration.current += 1;
      readController.current?.abort();
      readController.current = undefined;
      membershipGeneration.current += 1;
      membershipController.current?.abort();
      membershipController.current = undefined;
      membershipLocked.current = false;
      pendingMembership.current = undefined;
      tagGeneration.current += 1;
      tagController.current?.abort();
      tagController.current = undefined;
      tagLocked.current = false;
      pendingContactTag.current = undefined;
      selectedTagContact.current = "";
      selectedTag.current = "";
    };
  }, [load]);

  async function createList(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await client.createContactList({ name: listName, description });
      if (!mounted.current) return;
      setListName("");
      setDescription("");
      setMessage({ en: "List created.", tr: "Liste oluşturuldu." });
      await load();
    } catch (error: unknown) {
      if (mounted.current) {
        const code = safeAPIErrorCode(error);
        setMessage({
          en: `Failed to create list: ${code}`,
          tr: `Liste oluşturulamadı: ${code}`,
        });
      }
    }
  }

  async function createTag(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await client.createTag({ name: tagName, color });
      if (!mounted.current) return;
      setTagName("");
      setMessage({ en: "Tag created.", tr: "Etiket oluşturuldu." });
      await load();
    } catch (error: unknown) {
      if (mounted.current) {
        const code = safeAPIErrorCode(error);
        setMessage({
          en: `Failed to create tag: ${code}`,
          tr: `Etiket oluşturulamadı: ${code}`,
        });
      }
    }
  }

  function changeMembershipList(value: string) {
    pendingMembership.current = undefined;
    setMembershipListId(value);
    setMembershipNotice(null);
    setMembershipError("");
  }

  function changeMembershipContact(value: string) {
    pendingMembership.current = undefined;
    setMembershipContactId(value);
    setMembershipNotice(null);
    setMembershipError("");
  }

  async function mutateMembership(action: MembershipAction) {
    if (
      !canManage ||
      membershipListId === "" ||
      membershipContactId === "" ||
      membershipLocked.current
    ) {
      return;
    }
    membershipLocked.current = true;
    setMembershipBusy(action);
    setMembershipNotice(null);
    setMembershipError("");

    const fingerprint = `${action}:${membershipListId}:${membershipContactId}`;
    let pending = pendingMembership.current;
    let controller: AbortController | undefined;
    let generation = 0;
    try {
      if (pending === undefined || pending.fingerprint !== fingerprint) {
        pending = {
          fingerprint,
          idempotencyKey: client.createIdempotencyKey(),
        };
        pendingMembership.current = pending;
      }
      membershipController.current?.abort();
      controller = new AbortController();
      generation = membershipGeneration.current + 1;
      membershipGeneration.current = generation;
      membershipController.current = controller;

      if (action === "add") {
        await client.addContactListMember(
          membershipListId,
          membershipContactId,
          pending.idempotencyKey,
          controller.signal,
        );
      } else {
        await client.removeContactListMember(
          membershipListId,
          membershipContactId,
          pending.idempotencyKey,
          controller.signal,
        );
      }
      if (
        !mounted.current ||
        controller.signal.aborted ||
        generation !== membershipGeneration.current ||
        membershipController.current !== controller
      ) {
        return;
      }
      pendingMembership.current = undefined;
      setMembershipNotice(
        action === "add"
          ? {
              en: "Add command accepted by the server with exact 204.",
              tr: "Ekleme komutu sunucu tarafından exact 204 ile kabul edildi.",
            }
          : {
              en: "Remove command accepted by the server with exact 204.",
              tr: "Çıkarma komutu sunucu tarafından exact 204 ile kabul edildi.",
            },
      );
    } catch (error: unknown) {
      if (
        mounted.current &&
        (
          controller === undefined ||
          (
            !controller.signal.aborted &&
            generation === membershipGeneration.current &&
            membershipController.current === controller
          )
        )
      ) {
        setMembershipError(safeAPIErrorCode(error));
      }
    } finally {
      if (
        mounted.current &&
        (
          controller === undefined ||
          (
            generation === membershipGeneration.current &&
            membershipController.current === controller
          )
        )
      ) {
        if (controller !== undefined) {
          membershipController.current = undefined;
        }
        membershipLocked.current = false;
        setMembershipBusy(null);
      }
    }
  }

  function changeTagContact(value: string) {
    pendingContactTag.current = undefined;
    selectedTagContact.current = value;
    setTagContactId(value);
    setTagNotice(null);
    setTagError("");
  }

  function changeTag(value: string) {
    pendingContactTag.current = undefined;
    selectedTag.current = value;
    setTagId(value);
    setTagNotice(null);
    setTagError("");
  }

  async function addTagToContact() {
    if (
      !canManage ||
      state !== "ready" ||
      tagContactId === "" ||
      tagId === "" ||
      selectedTagContact.current !== tagContactId ||
      selectedTag.current !== tagId ||
      !contacts.some((contact) => contact.id === tagContactId) ||
      !tags.some((tag) => tag.id === tagId) ||
      tagLocked.current
    ) {
      return;
    }
    tagLocked.current = true;
    setTagBusy(true);
    setTagNotice(null);
    setTagError("");

    const contactId = tagContactId;
    const selectedTagId = tagId;
    const fingerprint = `add:${contactId}:${selectedTagId}`;
    const readGenerationAtSubmit = readGeneration.current;
    let pending = pendingContactTag.current;
    let controller: AbortController | undefined;
    let generation = 0;
    try {
      if (pending === undefined || pending.fingerprint !== fingerprint) {
        pending = {
          fingerprint,
          idempotencyKey: client.createIdempotencyKey(),
        };
        pendingContactTag.current = pending;
      }
      tagController.current?.abort();
      controller = new AbortController();
      generation = tagGeneration.current + 1;
      tagGeneration.current = generation;
      tagController.current = controller;

      await client.addContactTag(
        contactId,
        selectedTagId,
        pending.idempotencyKey,
        controller.signal,
      );
      if (
        !mounted.current ||
        controller.signal.aborted ||
        readGeneration.current !== readGenerationAtSubmit ||
        selectedTagContact.current !== contactId ||
        selectedTag.current !== selectedTagId ||
        generation !== tagGeneration.current ||
        tagController.current !== controller
      ) {
        return;
      }
      pendingContactTag.current = undefined;
      setTagNotice({
        en: "Add-tag command accepted by the server with exact 204.",
        tr: "Etiket ekleme komutu sunucu tarafından exact 204 ile kabul edildi.",
      });
    } catch (error: unknown) {
      if (
        mounted.current &&
        (
          controller === undefined ||
          (
            !controller.signal.aborted &&
            readGeneration.current === readGenerationAtSubmit &&
            selectedTagContact.current === contactId &&
            selectedTag.current === selectedTagId &&
            generation === tagGeneration.current &&
            tagController.current === controller
          )
        )
      ) {
        setTagError(safeAPIErrorCode(error));
      }
    } finally {
      if (
        mounted.current &&
        (
          controller === undefined ||
          (
            generation === tagGeneration.current &&
            tagController.current === controller
          )
        )
      ) {
        if (controller !== undefined) {
          tagController.current = undefined;
        }
        tagLocked.current = false;
        setTagBusy(false);
      }
    }
  }

  const membershipDisabled =
    !canManage ||
    state !== "ready" ||
    membershipListId === "" ||
    membershipContactId === "" ||
    membershipBusy !== null;

  const tagCommandDisabled =
    !canManage ||
    state !== "ready" ||
    tagContactId === "" ||
    tagId === "" ||
    tagBusy;

  return (
    <div className="phase2-layout">
      <section className="phase2-card">
        <h2>{l("New list", "Yeni liste")}</h2>
        <form className="phase2-form" onSubmit={createList}>
          <label>
            {l("List name", "Liste adı")}
            <input maxLength={200} required value={listName} onChange={(event) => setListName(event.target.value)} />
          </label>
          <label>
            {l("Description", "Açıklama")}
            <textarea maxLength={1000} value={description} onChange={(event) => setDescription(event.target.value)} />
          </label>
          <button className="primary-button" disabled={!canManage}>
            {l("Create list", "Liste oluştur")}
          </button>
        </form>
      </section>
      <section className="phase2-card">
        <h2>{l("New tag", "Yeni etiket")}</h2>
        <form className="phase2-form" onSubmit={createTag}>
          <label>
            {l("Tag name", "Etiket adı")}
            <input maxLength={200} required value={tagName} onChange={(event) => setTagName(event.target.value)} />
          </label>
          <label>
            {l("Color", "Renk")}
            <input type="color" value={color} onChange={(event) => setColor(event.target.value)} />
          </label>
          <button className="secondary-button" disabled={!canManage}>
            {l("Create tag", "Etiket oluştur")}
          </button>
        </form>
      </section>
      <section className="phase2-card phase2-span" aria-labelledby="membership-command-title">
        <h2 id="membership-command-title">
          {l("List membership command", "Liste üyeliği komutu")}
        </h2>
        <p className="field-help">
          {l(
            "This view does not list or infer existing memberships. It only reports the backend's exact 204 acceptance for the selected relationship.",
            "Bu ekran mevcut üyelikleri listelemez veya tahmin etmez. Yalnız seçili ilişki için backend'in exact 204 kabulünü raporlar.",
          )}
        </p>
        {!canManage && (
          <p className="phase2-message" role="status">
            {l(
              "Read-only: contacts.manage permission is required.",
              "Salt okunur: contacts.manage izni gerekli.",
            )}
          </p>
        )}
        <form
          className="phase2-form"
          aria-label={l("List membership command", "Liste üyeliği komutu")}
          onSubmit={(event) => {
            event.preventDefault();
            void mutateMembership("add");
          }}
        >
          <label>
            {l("Target list", "Hedef liste")}
            <select
              value={membershipListId}
              disabled={!canManage || state !== "ready" || membershipBusy !== null}
              onChange={(event) => changeMembershipList(event.target.value)}
              required
            >
              <option value="">{l("Select a list", "Liste seçin")}</option>
              {lists.map((list) => (
                <option key={list.id} value={list.id}>{list.name} · {list.id}</option>
              ))}
            </select>
          </label>
          <label>
            {l("PII-free contact", "PII içermeyen kişi")}
            <select
              value={membershipContactId}
              disabled={!canManage || state !== "ready" || membershipBusy !== null}
              onChange={(event) => changeMembershipContact(event.target.value)}
              required
            >
              <option value="">{l("Select a contact", "Kişi seçin")}</option>
              {contacts.map((contact) => (
                <option key={contact.id} value={contact.id}>
                  {l("Contact", "Kişi")} {contact.id} · {contact.source} · {contact.status}
                </option>
              ))}
            </select>
          </label>
          <div className="button-row">
            <button className="primary-button" disabled={membershipDisabled}>
              {membershipBusy === "add"
                ? l("Adding...", "Ekleniyor…")
                : l("Add to list", "Üyeliğe ekle")}
            </button>
            <button
              className="danger-button"
              type="button"
              disabled={membershipDisabled}
              onClick={() => void mutateMembership("remove")}
            >
              {membershipBusy === "remove"
                ? l("Removing...", "Çıkarılıyor…")
                : l("Remove from list", "Üyelikten çıkar")}
            </button>
          </div>
        </form>
        {membershipNoticeText !== "" && (
          <p className="phase2-message" role="status">
            {membershipNoticeText}{" "}
            {l(
              "This notice is not an authoritative membership list.",
              "Bu bildirim authoritative üyelik listesi değildir.",
            )}
          </p>
        )}
        {membershipError !== "" && (
          <p className="phase2-message" role="alert">
            {l(
              "Membership command failed. Error code:",
              "Üyelik komutu tamamlanamadı. Hata kodu:",
            )}{" "}
            {membershipError}
          </p>
        )}
      </section>
      <section className="phase2-card phase2-span" aria-labelledby="contact-tag-command-title">
        <h2 id="contact-tag-command-title">
          {l("Add tag to contact command", "Kişiye etiket ekleme komutu")}
        </h2>
        <p className="field-help">
          {l(
            "This view does not fetch or infer existing contact-tag relationships. It only reports the backend's exact empty 204 acceptance for the selected relationship.",
            "Bu ekran mevcut kişi-etiket ilişkilerini getirmez veya tahmin etmez. Yalnız seçili ilişki için backend'in exact boş 204 kabulünü raporlar.",
          )}
        </p>
        {!canManage && (
          <p className="phase2-message" role="status">
            {l(
              "Read-only: contacts.manage permission is required to tag contacts.",
              "Salt okunur: kişi etiketlemek için contacts.manage izni gerekli.",
            )}
          </p>
        )}
        <form
          className="phase2-form"
          aria-label={l("Add tag to contact command", "Kişiye etiket ekleme komutu")}
          onSubmit={(event) => {
            event.preventDefault();
            void addTagToContact();
          }}
        >
          <label>
            {l("PII-free contact to tag", "Etiketlenecek PII içermeyen kişi")}
            <select
              value={tagContactId}
              disabled={!canManage || state !== "ready" || tagBusy}
              onChange={(event) => changeTagContact(event.target.value)}
              required
            >
              <option value="">{l("Select a contact", "Kişi seçin")}</option>
              {contacts.map((contact) => (
                <option key={contact.id} value={contact.id}>
                  {l("Contact", "Kişi")} {contact.id} · {contact.source} · {contact.status}
                </option>
              ))}
            </select>
          </label>
          <label>
            {l("Tag to add", "Eklenecek etiket")}
            <select
              value={tagId}
              disabled={!canManage || state !== "ready" || tagBusy}
              onChange={(event) => changeTag(event.target.value)}
              required
            >
              <option value="">{l("Select a tag", "Etiket seçin")}</option>
              {tags.map((tag) => (
                <option key={tag.id} value={tag.id}>{tag.name} · {tag.id}</option>
              ))}
            </select>
          </label>
          <button className="secondary-button" disabled={tagCommandDisabled}>
            {tagBusy
              ? l("Tagging...", "Etiketleniyor…")
              : l("Add tag to contact", "Etiketi kişiye ekle")}
          </button>
        </form>
        {tagNoticeText !== "" && (
          <p className="phase2-message" role="status">
            {tagNoticeText}{" "}
            {l(
              "This notice is not an authoritative contact-tag list.",
              "Bu bildirim authoritative kişi-etiket listesi değildir.",
            )}
          </p>
        )}
        {tagError !== "" && (
          <p className="phase2-message" role="alert">
            {l(
              "Tag assignment command failed. Error code:",
              "Etiket ekleme komutu tamamlanamadı. Hata kodu:",
            )}{" "}
            {tagError}
          </p>
        )}
      </section>
      <section className="phase2-card">
        <h2>{l("Lists", "Listeler")}</h2>
        <NamedRecords state={state} records={lists} empty={l("No lists yet.", "Henüz liste yok.")} />
      </section>
      <section className="phase2-card">
        <h2>{l("Tags", "Etiketler")}</h2>
        <NamedRecords state={state} records={tags} empty={l("No tags yet.", "Henüz etiket yok.")} />
      </section>
      {state === "error" && (
        <p className="phase2-message" role="alert">
          {l("Failed to load records:", "Kayıtlar alınamadı:")} {messageText}
        </p>
      )}
      {messageText !== "" && state !== "error" && (
        <p className="phase2-message" role="status">{messageText}</p>
      )}
    </div>
  );
}

function NamedRecords({
  empty,
  records,
  state,
}: {
  readonly empty: string;
  readonly records: readonly NamedRecord[];
  readonly state: LoadState;
}) {
  const { l } = useLocale();
  if (state === "loading") {
    return <p role="status">{l("Loading records...", "Kayıtlar yükleniyor…")}</p>;
  }
  if (state === "ready" && records.length === 0) {
    return <p className="phase2-empty">{empty}</p>;
  }
  return (
    <ul className="record-list compact">
      {records.map((record) => (
        <li key={record.id}>
          <div><strong>{record.name}</strong><span>{record.description ?? record.id.slice(0, 8)}</span></div>
          {record.color !== undefined && (
            <span
              className="color-swatch"
              style={{ backgroundColor: record.color }}
              aria-label={`${l("Color", "Renk")} ${record.color}`}
            />
          )}
        </li>
      ))}
    </ul>
  );
}
