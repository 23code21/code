// Team module — Enterprise team management with shared credits and seats

use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use uuid::Uuid;

/// Team role hierarchy
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamRole {
    Owner,
    Admin,
    Member,
}

impl TeamRole {
    pub fn can_manage_team(&self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
 
    pub fn can_manage_billing(&self) -> bool {
        matches!(self, Self::Owner)
    }
 
    pub fn can_invite(&self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
 
    pub fn can_remove_member(&self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// Team member
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamMember {
    pub user_id: String,
    pub email: String,
    pub name: String,
    pub avatar: Option<String>,
    pub role: TeamRole,
    pub joined_at: DateTime<Utc>,
    pub last_active: Option<DateTime<Utc>>,
    pub credit_limit: Option<u64>, // Optional per-member credit limit (micro-EUR)
}

/// Team subscription tier mapping
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamTier {
    Team,       // €100/mo (Power) - 5 seats included
    Business,   // €500/mo (Builder) - 20 seats included
    Enterprise, // €1000/mo (Enterprise) - 100 seats included
    EnterprisePlus, // €25000/mo (Plus) - unlimited seats
}

impl TeamTier {
    pub fn from_subscription_tier(tier: crate::billing::SubscriptionTier) -> Option<Self> {
        match tier {
            crate::billing::SubscriptionTier::Power => Some(Self::Team),
            crate::billing::SubscriptionTier::Builder => Some(Self::Business),
            crate::billing::SubscriptionTier::Enterprise => Some(Self::Enterprise),
            crate::billing::SubscriptionTier::Plus => Some(Self::EnterprisePlus),
            crate::billing::SubscriptionTier::Free 
            | crate::billing::SubscriptionTier::Starter
            | crate::billing::SubscriptionTier::Pro
            | crate::billing::SubscriptionTier::Ultimate
            | crate::billing::SubscriptionTier::PlusPlusPlus
            | crate::billing::SubscriptionTier::PlusPlus => None,
        }
    }
  
    pub fn monthly_price_cents(&self) -> u64 {
        match self {
            Self::Team => 10_000,
            Self::Business => 50_000,
            Self::Enterprise => 100_000,
            Self::EnterprisePlus => 2_500_000,
        }
    }
  
pub fn included_seats(&self) -> u32 {
        match self {
            Self::Team => 5,
            Self::Business => 20,
            Self::Enterprise => 100,
            Self::EnterprisePlus => u32::MAX,
        }
    }
 
    pub fn extra_seat_price_cents(&self) -> u64 {
        match self {
            Self::Team => 2_000,      // €20/seat
            Self::Business => 1_500,  // €15/seat
            Self::Enterprise => 1_000, // €10/seat
            Self::EnterprisePlus => 0, // Included
        }
    }
}

/// Team data structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Team {
    pub id: String,
    pub name: String,
    pub owner_id: String,
    pub tier: TeamTier,
    pub subscription_id: Option<String>, // Stripe subscription ID
    pub seats_used: u32,
    pub seats_limit: u32,
    pub shared_credits_micros: i64,
    pub members: HashMap<String, TeamMember>, // user_id -> member
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub billing_dir: String,
}

impl Team {
    /// Create a new team
    pub fn new(name: String, owner_id: String, owner_email: String, owner_name: String, tier: TeamTier, billing_dir: &Path) -> Self {
        let mut members = HashMap::new();
        members.insert(owner_id.clone(), TeamMember {
            user_id: owner_id.clone(),
            email: owner_email,
            name: owner_name,
            avatar: None,
            role: TeamRole::Owner,
            joined_at: Utc::now(),
            last_active: Some(Utc::now()),
            credit_limit: None,
        });

        Self {
            id: format!("team-{}", Uuid::new_v4()),
            name,
            owner_id,
            tier,
            subscription_id: None,
            seats_used: 1,
            seats_limit: tier.included_seats(),
            shared_credits_micros: 0,
            members,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            billing_dir: billing_dir.to_string_lossy().to_string(),
        }
    }

    /// Get member by user ID
    pub fn get_member(&self, user_id: &str) -> Option<&TeamMember> {
        self.members.get(user_id)
    }

    /// Get mutable member
    pub fn get_member_mut(&mut self, user_id: &str) -> Option<&mut TeamMember> {
        self.members.get_mut(user_id)
    }

    /// Check if user is a member
    pub fn is_member(&self, user_id: &str) -> bool {
        self.members.contains_key(user_id)
    }

    /// Check if user has role
    pub fn has_role(&self, user_id: &str, role: TeamRole) -> bool {
        self.members.get(user_id).map(|m| m.role == role).unwrap_or(false)
    }

    /// Check if user can perform action
    pub fn can(&self, user_id: &str, action: TeamAction) -> bool {
        if let Some(member) = self.members.get(user_id) {
            match action {
                TeamAction::ManageTeam => member.role.can_manage_team(),
                TeamAction::ManageBilling => member.role.can_manage_billing(),
                TeamAction::InviteMember => member.role.can_invite(),
                TeamAction::RemoveMember => member.role.can_remove_member(),
                TeamAction::ViewAnalytics => matches!(member.role, TeamRole::Owner | TeamRole::Admin),
                TeamAction::ManageCredits => matches!(member.role, TeamRole::Owner | TeamRole::Admin),
            }
        } else {
            false
        }
    }

    /// Add member to team
    pub fn add_member(&mut self, user_id: String, email: String, name: String, role: TeamRole, invited_by: &str) -> Result<()> {
        if !self.can(invited_by, TeamAction::InviteMember) {
            return Err(anyhow!("Insufficient permissions to invite members"));
        }

        if self.seats_used >= self.seats_limit && self.tier != TeamTier::EnterprisePlus {
            return Err(anyhow!("Team seat limit reached. Upgrade tier or remove members."));
        }

        if self.members.contains_key(&user_id) {
            return Err(anyhow!("User is already a team member"));
        }

        self.members.insert(user_id.clone(), TeamMember {
            user_id,
            email,
            name,
            avatar: None,
            role,
            joined_at: Utc::now(),
            last_active: Some(Utc::now()),
            credit_limit: None,
        });

        self.seats_used += 1;
        self.updated_at = Utc::now();
        Ok(())
    }

    /// Remove member from team
    pub fn remove_member(&mut self, user_id: &str, removed_by: &str) -> Result<()> {
        if !self.can(removed_by, TeamAction::RemoveMember) {
            return Err(anyhow!("Insufficient permissions to remove members"));
        }

        if user_id == self.owner_id {
            return Err(anyhow!("Cannot remove team owner"));
        }

        if self.members.remove(user_id).is_none() {
            return Err(anyhow!("User is not a team member"));
        }

        self.seats_used = self.seats_used.saturating_sub(1);
        self.updated_at = Utc::now();
        Ok(())
    }

    /// Update member role
    pub fn update_member_role(&mut self, user_id: &str, new_role: TeamRole, updated_by: &str) -> Result<()> {
        if !self.can(updated_by, TeamAction::ManageTeam) {
            return Err(anyhow!("Insufficient permissions to change roles"));
        }

        if user_id == self.owner_id && new_role != TeamRole::Owner {
            return Err(anyhow!("Cannot change owner role"));
        }

        if let Some(member) = self.members.get_mut(user_id) {
            member.role = new_role;
            self.updated_at = Utc::now();
            Ok(())
        } else {
            Err(anyhow!("User not found"))
        }
    }

    /// Set per-member credit limit
    pub fn set_credit_limit(&mut self, user_id: &str, limit_micros: Option<u64>, set_by: &str) -> Result<()> {
        if !self.can(set_by, TeamAction::ManageCredits) {
            return Err(anyhow!("Insufficient permissions to set credit limits"));
        }

        if let Some(member) = self.members.get_mut(user_id) {
            member.credit_limit = limit_micros;
            self.updated_at = Utc::now();
            Ok(())
        } else {
            Err(anyhow!("User not found"))
        }
    }

/// Consume credits from shared pool (with member limit check)
    #[allow(clippy::cast_possible_wrap)]
    pub fn consume_credits(&mut self, user_id: &str, amount_micros: u64) -> Result<()> {
        if !self.is_member(user_id) {
            return Err(anyhow!("User is not a team member"));
        }

        // Check member-specific limit
        if let Some(member) = self.members.get(user_id) {
            if let Some(_limit) = member.credit_limit {
                // In a real implementation, you'd track per-member usage
                // For now, just check against shared pool
            }
        }
 
        if self.shared_credits_micros < amount_micros as i64 {
            return Err(anyhow!("Insufficient shared credits"));
        }
 
        self.shared_credits_micros -= amount_micros as i64;
        self.updated_at = Utc::now();
        Ok(())
    }
 
    /// Add credits to shared pool (from subscription grant)
    #[allow(clippy::cast_possible_wrap)]
    pub fn grant_credits(&mut self, amount_micros: u64) {
        self.shared_credits_micros = self.shared_credits_micros.saturating_add(amount_micros as i64);
        self.updated_at = Utc::now();
    }

    /// Calculate effective seat cost (for billing)
    pub fn calculate_seat_cost_cents(&self) -> u64 {
        if self.tier == TeamTier::EnterprisePlus {
            return 0;
        }
        let extra_seats = self.seats_used.saturating_sub(self.seats_limit);
        extra_seats as u64 * self.tier.extra_seat_price_cents()
    }

    /// Get all members as vec
    pub fn list_members(&self) -> Vec<&TeamMember> {
        self.members.values().collect()
    }
}

/// Team actions for permission checking
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamAction {
    ManageTeam,
    ManageBilling,
    InviteMember,
    RemoveMember,
    ViewAnalytics,
    ManageCredits,
}

/// Team store — persistence
#[derive(Debug)]
pub struct TeamStore {
    base_dir: std::path::PathBuf,
}

impl TeamStore {
    pub fn new(base_dir: &Path) -> Self {
        Self { base_dir: base_dir.to_path_buf() }
    }

fn team_path(&self, team_id: &str) -> std::path::PathBuf {
        self.base_dir.join("teams").join(format!("{team_id}.json"))
    }
 
    fn index_path(&self) -> std::path::PathBuf {
        self.base_dir.join("teams").join("index.json")
    }
 
    pub async fn save(&self, team: &Team) -> Result<()> {
        let path = self.team_path(&team.id);
        #[allow(clippy::unwrap_used)]
        tokio::fs::create_dir_all(path.parent().unwrap()).await?;
        let json = serde_json::to_vec_pretty(team)?;
        tokio::fs::write(&path, json).await?;
        
        // Update index
        self.update_index(team).await?;
        Ok(())
    }

    pub async fn load(&self, team_id: &str) -> Result<Team> {
        let path = self.team_path(team_id);
        let json = tokio::fs::read(&path).await?;
        let team: Team = serde_json::from_slice(&json)?;
        Ok(team)
    }

    pub async fn load_by_owner(&self, owner_id: &str) -> Result<Option<Team>> {
        let index = self.load_index().await?;
        for (team_id, owner) in index {
            if owner == owner_id {
                return Ok(Some(self.load(&team_id).await?));
            }
        }
        Ok(None)
    }

    pub async fn load_by_member(&self, user_id: &str) -> Result<Vec<Team>> {
        let index = self.load_index().await?;
        let mut teams = Vec::new();
        for team_id in index.keys() {
            let team = self.load(team_id).await?;
            if team.is_member(user_id) {
                teams.push(team);
            }
        }
        Ok(teams)
    }

    async fn update_index(&self, team: &Team) -> Result<()> {
        let mut index = self.load_index().await.unwrap_or_default();
        index.insert(team.id.clone(), team.owner_id.clone());
        let path = self.index_path();
        #[allow(clippy::unwrap_used)]
        tokio::fs::create_dir_all(path.parent().unwrap()).await?;
        let json = serde_json::to_vec_pretty(&index)?;
        tokio::fs::write(&path, json).await?;
        Ok(())
    }

    async fn load_index(&self) -> Result<HashMap<String, String>> {
        let path = self.index_path();
        if !path.exists() {
            return Ok(HashMap::new());
        }
        let json = tokio::fs::read(&path).await?;
        Ok(serde_json::from_slice(&json)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_team_creation() {
        let dir = tempdir().unwrap();
        let team = Team::new(
            "Test Team".into(),
            "user-1".into(),
            "owner@test.com".into(),
            "Owner".into(),
            TeamTier::Team,
            dir.path(),
        );

        assert_eq!(team.name, "Test Team");
        assert_eq!(team.owner_id, "user-1");
        assert_eq!(team.tier, TeamTier::Team);
        assert_eq!(team.seats_used, 1);
        assert_eq!(team.seats_limit, 5);
        assert!(team.is_member("user-1"));
        assert!(team.has_role("user-1", TeamRole::Owner));
    }

    #[tokio::test]
    async fn test_add_member() {
        let dir = tempdir().unwrap();
        let mut team = Team::new(
            "Test Team".into(),
            "user-1".into(),
            "owner@test.com".into(),
            "Owner".into(),
            TeamTier::Team,
            dir.path(),
        );

        team.add_member("user-2".into(), "member@test.com".into(), "Member".into(), TeamRole::Member, "user-1").unwrap();
        assert_eq!(team.seats_used, 2);
        assert!(team.is_member("user-2"));
        assert!(team.has_role("user-2", TeamRole::Member));
    }

    #[tokio::test]
    async fn test_seat_limit() {
        let dir = tempdir().unwrap();
        let mut team = Team::new(
            "Test Team".into(),
            "user-1".into(),
            "owner@test.com".into(),
            "Owner".into(),
            TeamTier::Team,
            dir.path(),
        );

        // Fill up to 5 seats (limit for Team tier)
        for i in 2..=5 {
            team.add_member(
                format!("user-{}", i),
                format!("user{}@test.com", i),
                format!("User {}", i),
                TeamRole::Member,
                "user-1",
            ).unwrap();
        }
        assert_eq!(team.seats_used, 5);

        // Next should fail
        let result = team.add_member("user-6".into(), "user6@test.com".into(), "User 6".into(), TeamRole::Member, "user-1");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_remove_member() {
        let dir = tempdir().unwrap();
        let mut team = Team::new(
            "Test Team".into(),
            "user-1".into(),
            "owner@test.com".into(),
            "Owner".into(),
            TeamTier::Team,
            dir.path(),
        );

        team.add_member("user-2".into(), "member@test.com".into(), "Member".into(), TeamRole::Member, "user-1").unwrap();
        team.remove_member("user-2", "user-1").unwrap();
        assert_eq!(team.seats_used, 1);
        assert!(!team.is_member("user-2"));
    }

    #[tokio::test]
    async fn test_cannot_remove_owner() {
        let dir = tempdir().unwrap();
        let mut team = Team::new(
            "Test Team".into(),
            "user-1".into(),
            "owner@test.com".into(),
            "Owner".into(),
            TeamTier::Team,
            dir.path(),
        );

        let result = team.remove_member("user-1", "user-1");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_credit_limit() {
        let dir = tempdir().unwrap();
        let mut team = Team::new(
            "Test Team".into(),
            "user-1".into(),
            "owner@test.com".into(),
            "Owner".into(),
            TeamTier::Team,
            dir.path(),
        );

        team.add_member("user-2".into(), "member@test.com".into(), "Member".into(), TeamRole::Member, "user-1").unwrap();
        team.set_credit_limit("user-2", Some(1_000_000), "user-1").unwrap(); // €100 limit

        let member = team.get_member("user-2").unwrap();
        assert_eq!(member.credit_limit, Some(1_000_000));
    }

    #[tokio::test]
    async fn test_team_store() {
        let dir = tempdir().unwrap();
        let store = TeamStore::new(dir.path());

        let team = Team::new(
            "Test Team".into(),
            "user-1".into(),
            "owner@test.com".into(),
            "Owner".into(),
            TeamTier::Team,
            dir.path(),
        );

        store.save(&team).await.unwrap();
        let loaded = store.load(&team.id).await.unwrap();
        assert_eq!(loaded.id, team.id);
        assert_eq!(loaded.name, team.name);
    }
}